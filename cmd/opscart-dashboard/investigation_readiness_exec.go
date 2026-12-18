package main

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The readiness executor runs one explicit, local readiness investigation:
// it assesses the evidence already available, and only if the planner
// proposes reading the current log of a pinned, verified run, and a trusted
// server-side decision allows it, performs that one read and feeds the
// accepted result back to the planner once. Every other proposal is returned
// as advice and never executed. It has no route, starts nothing on scans,
// calls no AI provider, writes nothing and persists nothing it collects.

// readinessStop is why one invocation ended.
type readinessStop string

const (
	stopPlannerDone     readinessStop = "planner_stopped" // nothing proposed
	stopAdvice          readinessStop = "advice_only"     // a check this executor never runs
	stopApprovalMissing readinessStop = "approval_missing"
	stopDenied          readinessStop = "authorization_denied"
	stopLogsDisabled    readinessStop = "logs_disabled"
	stopNotReporting    readinessStop = "cluster_not_reporting"
	stopForeignCluster  readinessStop = "foreign_cluster"
	stopInputRefused    readinessStop = "input_refused"
	stopTargetUnpinned  readinessStop = "target_unconfirmed"
	stopEpisodeChanged  readinessStop = "episode_changed" // another episode is active
	stopPublished       readinessStop = "published_identity_changed"
	stopNoCollector     readinessStop = "collector_unavailable"
	stopPrecheck        readinessStop = "live_precheck_failed"
	stopPostcheck       readinessStop = "live_postcheck_failed"
	stopViolation       readinessStop = "collector_contract_violation"
	stopBudget          readinessStop = "budget_exhausted"
	stopDeadline        readinessStop = "deadline_exceeded"
	stopCanceled        readinessStop = "canceled"
	stopNoEvidence      readinessStop = "collected_without_evidence"
	stopCollected       readinessStop = "collected"
	stopNotRepeated     readinessStop = "read_not_repeated" // the reassessment proposed it again
)

// Episode stops: why the trusted episode source returned no episode. Each is
// a fixed code; the source never passes on a store error or identifier.
const (
	stopEpisodeUnavailable readinessStop = "episode_unavailable"        // no active record, or no trusted source
	stopEpisodeIncomplete  readinessStop = "episode_history_incomplete" // the record cannot prove its episode
	stopEpisodeAmbiguous   readinessStop = "episode_ambiguous"          // several records could be the episode
	stopClusterAmbiguous   readinessStop = "cluster_identity_ambiguous" // the context's physical cluster is unproven
	stopEpisodeLookup      readinessStop = "episode_lookup_failed"      // the store could not be read
)

// episodeStop admits only the episode stops above, so a source cannot report
// any other code through this path.
func episodeStop(stop readinessStop) readinessStop {
	switch stop {
	case stopEpisodeIncomplete, stopEpisodeAmbiguous, stopClusterAmbiguous, stopEpisodeLookup, stopForeignCluster:
		return stop
	}
	return stopEpisodeUnavailable
}

// readinessDeps is what the executor reads. Every state check is a function
// so that it is evaluated at the moment of use, not captured once. The
// executor passes raw dashboard contexts to every function and to the
// reader, never planner keys. A nil authorizer means no approval: plan only.
// A nil reader means collection is unavailable. episode returns the active
// episode and "", or one of the episode stops; a nil episode source means no
// episode can be verified.
type readinessDeps struct {
	clock       func() time.Time
	reporting   func(context string) bool
	logsAllowed func() bool
	projection  func(context string) *readinessProjection
	episode     func(context, fingerprint string) (investigation.Episode, readinessStop)
	authorize   readinessAuthorizer
	reader      readinessReaderFactory
	limits      readinessLimits
}

// readinessRun is the internal result of one invocation. Assessments, the
// pin and the report carry identifiers and are never serialized: use
// presentation.
type readinessRun struct {
	stop        readinessStop
	mismatch    identityMismatch
	initial     investigation.Assessment
	final       *investigation.Assessment
	report      readinessReport
	pin         *readinessPin
	outcome     collectOutcome // empty when no read was proposed
	discarded   bool           // a completed read was not accepted
	unsupported int            // signals dropped as unsupported
	late        int            // signals dropped as stamped after the attempt
	omitted     int            // records the classifier could not classify
	usage       readinessUsage
	observedAt  time.Time // pod status collection by acquisition
	attemptedAt time.Time
	collectedAt time.Time
}

type readinessExecution struct {
	deps   readinessDeps
	req    readinessRequest
	budget *readinessBudget
	run    readinessRun
	pin    readinessPin
	reader readinessReader
}

// executeReadiness runs one invocation with a fresh budget. Now, budget,
// staleness and the logs setting in req are set here from deps; the incident
// identity, window and already collected findings come from the caller.
func executeReadiness(ctx context.Context, deps readinessDeps, req readinessRequest) readinessRun {
	if deps.clock == nil || deps.projection == nil || deps.reporting == nil || deps.logsAllowed == nil {
		return readinessRun{stop: stopInputRefused}
	}
	// Callers may tighten the ceilings for an invocation.
	l := &deps.limits
	l.steps = min(l.steps, defaultReadinessLimits.steps)
	l.requests = min(l.requests, defaultReadinessLimits.requests)
	l.bytes = min(l.bytes, defaultReadinessLimits.bytes)
	l.total = min(l.total, defaultReadinessLimits.total)
	if l.verifyReserve <= 0 {
		l.verifyReserve = defaultReadinessLimits.verifyReserve
	}
	x := &readinessExecution{deps: deps, req: req, budget: newReadinessBudget(deps.limits)}
	ctx, cancel := context.WithTimeout(ctx, deps.limits.total)
	defer cancel()
	x.run.stop = x.execute(ctx)
	x.run.usage = x.budget.usage()
	return x.run
}

func (x *readinessExecution) execute(ctx context.Context) readinessStop {
	proj := x.deps.projection(x.req.cluster)
	x.req.now = x.deps.clock()
	x.req.stale = !x.deps.reporting(x.req.cluster)
	x.req.logsEnabled = x.deps.logsAllowed()
	in, initial, stop := x.assess(ctx, proj, x.req)
	if stop != "" {
		return stop
	}
	x.run.initial, x.run.observedAt = initial, in.Pod.CollectedAt
	switch {
	case initial.Next == nil && initial.Stop == investigation.StopStale:
		return stopNotReporting
	case initial.Next == nil && interrupted(ctx) != "":
		return interrupted(ctx)
	case initial.Next == nil:
		return stopPlannerDone
	case initial.Next.Check != investigation.CheckCurrentLog:
		return stopAdvice
	}
	x.run.outcome = collectSkipped
	if stop := x.prepare(ctx, in, initial.Next); stop != "" {
		return stop
	}
	result, stop := x.collect(ctx)
	if stop != "" {
		return stop
	}
	return x.accept(ctx, proj, result)
}

// assess charges one step and runs the planner. Its Budget counts the pass
// itself, so the last permitted pass can still return advice.
func (x *readinessExecution) assess(ctx context.Context, proj *readinessProjection,
	req readinessRequest) (investigation.Input, investigation.Assessment, readinessStop) {
	var none investigation.Assessment
	req.budget = x.budget.stepsLeft()
	if !x.budget.step() {
		return investigation.Input{}, none, stopBudget
	}
	in, report, err := readinessInput(proj, req)
	x.run.report = report
	if err != nil {
		return in, none, inputStop(err)
	}
	out, err := investigation.Assess(ctx, in)
	if stop := interrupted(ctx); stop != "" {
		return in, none, stop
	}
	if err != nil {
		return in, none, inputStop(err)
	}
	return in, out, ""
}

func inputStop(err error) readinessStop {
	if errors.Is(err, investigation.ErrForeignCluster) {
		return stopForeignCluster
	}
	return stopInputRefused
}

// prepare pins the target and checks approval, ceilings and current state
// before the reader is opened. Nothing here makes a physical request.
func (x *readinessExecution) prepare(ctx context.Context, in investigation.Input, step *investigation.Step) readinessStop {
	pin, mismatch := pinReadTarget(x.req, in, step)
	if mismatch != mismatchNone {
		x.run.mismatch = mismatch
		return stopTargetUnpinned
	}
	x.pin = pin
	x.run.pin = &pin
	switch {
	case x.deps.authorize == nil:
		return stopApprovalMissing
	case !x.deps.authorize(investigation.CheckCurrentLog, pin):
		return stopDenied
	case x.deps.reader == nil:
		return stopNoCollector
	// The read and its reassessment; pre-read, read and post-read requests.
	case x.budget.stepsLeft() < 2 || x.budget.available() < 3 || x.budget.bytesLeft() <= 0:
		return stopBudget
	case !x.timeLeft(ctx):
		return stopDeadline
	}
	return x.guard(ctx)
}

// timeLeft reports whether the shared deadline still leaves the read some
// time after the post-read verification's reserve.
func (x *readinessExecution) timeLeft(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ok && time.Until(deadline) > x.deps.limits.verifyReserve
}

// guard checks cancellation, reporting state, current policy and approval,
// the incident episode and the published identity. It runs before the
// reader is opened, again right before the read, and before a result is
// accepted.
func (x *readinessExecution) guard(ctx context.Context) readinessStop {
	if stop := interrupted(ctx); stop != "" {
		return stop
	}
	p := x.pin
	switch {
	case !x.deps.reporting(p.context):
		return stopNotReporting
	case !x.deps.logsAllowed():
		return stopLogsDisabled
	case !x.deps.authorize(investigation.CheckCurrentLog, p):
		return stopDenied
	}
	if x.deps.episode == nil {
		return stopEpisodeUnavailable
	}
	switch episode, stop := x.deps.episode(p.context, p.fingerprint); {
	case stop != "":
		return episodeStop(stop)
	case !sameEpisode(episode, p.episode):
		return stopEpisodeChanged
	}
	if mismatch := p.verifyPublished(x.deps.projection(p.context)); mismatch != mismatchNone {
		x.run.mismatch = mismatch
		return stopPublished
	}
	return interrupted(ctx)
}

func interrupted(ctx context.Context) readinessStop {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return stopDeadline
	case ctx.Err() != nil:
		return stopCanceled
	}
	return ""
}

// collect opens the reader, verifies the live run, reads once and verifies
// again. One post-read request is held back before the first request so
// that retries before the read cannot consume it. The read gets its own
// deadline, earlier than the shared one by the verification reserve, so a
// slow read is a timeout and not a lost verification. A read is never
// retried.
func (x *readinessExecution) collect(ctx context.Context) (currentLogResult, readinessStop) {
	var none currentLogResult
	reader, ok := x.deps.reader(x.pin.context, x.budget)
	if !ok || reader == nil {
		return none, stopNoCollector
	}
	if stop := x.guard(ctx); stop != "" {
		return none, stop
	}
	x.reader = reader
	x.budget.hold(1)
	if stop := x.verify(ctx, stopPrecheck); stop != "" {
		return none, stop
	}
	if stop := x.guard(ctx); stop != "" {
		return none, stop
	}
	if x.budget.available() < 1 || !x.budget.step() {
		return none, stopBudget
	}
	if !x.timeLeft(ctx) {
		return none, stopDeadline
	}
	deadline, _ := ctx.Deadline()
	readCtx, cancel := context.WithDeadline(ctx, deadline.Add(-x.deps.limits.verifyReserve))
	defer cancel()
	maxBytes := x.budget.bytesLeft()
	x.run.attemptedAt = x.deps.clock()
	before := x.budget.usage().Requests
	result := reader.currentLog(readCtx, currentLogRequest{namespace: x.pin.namespace,
		pod: x.pin.pod, container: x.pin.container.name, maxBytes: maxBytes, attemptedAt: x.run.attemptedAt})
	// Never expose a reader-supplied string on a rejected or interrupted path.
	valid := result.valid(maxBytes)
	x.run.outcome = collectFailed
	switch result.outcome {
	case collectLines, collectEmpty, collectDenied, collectTimeout, collectTruncated,
		collectUnsupported, collectFailed, collectSkipped, collectCanceled:
		x.run.outcome = result.outcome
	}
	if stop := interrupted(ctx); stop != "" {
		if stop == stopCanceled {
			x.run.outcome = collectCanceled
		}
		// Bytes consumed before the interruption still count.
		if result.bytes > 0 && result.bytes <= maxBytes {
			x.budget.chargeBytes(result.bytes)
		}
		x.run.discarded = true
		return none, stop
	}
	switch {
	case x.budget.wasRefused():
		x.run.discarded = true
		return none, stopBudget
	case readCtx.Err() != nil:
		// Content returned after the read's deadline is not trusted. Bytes
		// within the request still count against the invocation.
		if result.bytes > 0 && result.bytes <= maxBytes {
			x.budget.chargeBytes(result.bytes)
		}
		result = currentLogResult{outcome: collectTimeout}
		x.run.outcome = collectTimeout
	case !valid || !x.budget.chargeBytes(result.bytes):
		x.run.discarded = true
		return none, stopViolation
	case x.budget.usage().Requests == before && result.requiresAttempt():
		x.run.discarded = true
		return none, stopViolation
	}
	x.budget.release()
	if stop := x.verify(ctx, stopPostcheck); stop != "" {
		x.run.discarded = true
		return none, stop
	}
	x.run.collectedAt = x.deps.clock()
	return result, ""
}

// verify confirms the live pod is still the pinned run, through the same
// reader that reads the log.
func (x *readinessExecution) verify(ctx context.Context, failed readinessStop) readinessStop {
	before := x.budget.usage().Requests
	pod, outcome := x.reader.livePod(ctx, x.pin.namespace, x.pin.pod)
	if stop := interrupted(ctx); stop != "" {
		return stop
	}
	if x.budget.wasRefused() {
		return stopBudget
	}
	// Detect missing accounting. The transport must still enforce each attempt.
	if outcome == liveFound && x.budget.usage().Requests == before {
		return stopViolation
	}
	if mismatch := x.pin.verifyLive(pod, outcome); mismatch != mismatchNone {
		x.run.mismatch = mismatch
		return failed
	}
	return ""
}

// accept rechecks current state, then feeds the read back to the planner
// once, against the same scan the target was pinned from. A read the planner
// would propose again is reported, never repeated.
func (x *readinessExecution) accept(ctx context.Context, proj *readinessProjection, result currentLogResult) readinessStop {
	if stop := x.guard(ctx); stop != "" {
		x.run.discarded = true
		return stop
	}
	taken := make(map[string]bool, len(x.req.logs))
	for _, f := range x.req.logs {
		taken[f.id] = true
	}
	findings, drops := result.findings(x.pin, x.run.attemptedAt, taken)
	x.run.unsupported, x.run.late, x.run.omitted = drops.unsupported, drops.late, result.omitted
	if len(findings) == 0 {
		return stopNoEvidence
	}
	req := x.req
	req.logs = append(slices.Clone(x.req.logs), findings...)
	req.now = x.run.collectedAt
	_, final, stop := x.assess(ctx, proj, req)
	if stop != "" {
		x.run.discarded = true
		return stop
	}
	x.run.final = &final
	if final.Next != nil && final.Next.Check == investigation.CheckCurrentLog {
		return stopNotRepeated
	}
	return stopCollected
}
