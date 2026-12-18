package main

import (
	"context"
	"strconv"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// readinessReader is the collection boundary of one readiness investigation.
// The executor opens one reader per invocation, for the pinned raw dashboard
// context, and uses it for the pre-read verification, the read and the
// post-read verification, so all three go through the same authorized
// client.
//
// Contract for an implementation:
//   - Charge budget.attempt() before every physical request, retries
//     included, for example by installing budget.wrap on the client's
//     transport. A refused attempt must not reach the wire.
//   - livePod reads the pod by name with one GET and reports its UID and its
//     application containers' current status, as readinessContainers does
//     for a scan.
//   - currentLog reads only the current run of the named container: never
//     the previous run, another container or another pod, and no discovery
//     or fallback. It reads at most maxBytes and reports the bytes read.
//   - Results carry codes, counts, times and HTTP statuses only. Raw log
//     text, error strings and object references never cross this boundary.
type readinessReader interface {
	livePod(ctx context.Context, namespace, name string) (livePod, liveOutcome)
	currentLog(ctx context.Context, req currentLogRequest) currentLogResult
}

// readinessReaderFactory opens a reader for a raw dashboard context, never a
// planner key. It must make no physical request itself.
type readinessReaderFactory func(context string, budget *readinessBudget) (readinessReader, bool)

// readinessAuthorizer is a trusted server-side decision for one action on
// one pinned target. It is consulted again before results are accepted, so
// a revoked decision discards a completed read. It never covers disclosure
// to an AI provider.
type readinessAuthorizer func(action investigation.Check, pin readinessPin) bool

// liveOutcome is the result of one live pod lookup.
type liveOutcome string

const (
	liveFound    liveOutcome = "found"
	liveNotFound liveOutcome = "not_found"
	liveDenied   liveOutcome = "denied"
	liveFailed   liveOutcome = "failed"
)

// livePod is a live pod's identity and current application container status.
type livePod struct {
	uid        string
	containers []readinessContainer
}

type currentLogRequest struct {
	namespace, pod, container string
	maxBytes                  int64
	attemptedAt               time.Time
}

// collectOutcome is the result of the one current log read. The executor
// assigns canceled and skipped itself.
type collectOutcome string

const (
	collectLines       collectOutcome = "lines" // read in full and classified
	collectEmpty       collectOutcome = "empty"
	collectDenied      collectOutcome = "denied"
	collectTimeout     collectOutcome = "timeout"
	collectTruncated   collectOutcome = "truncated" // byte limit reached; coverage partial
	collectUnsupported collectOutcome = "unsupported"
	collectFailed      collectOutcome = "failed"
	collectCanceled    collectOutcome = "canceled"
	collectSkipped     collectOutcome = "skipped" // proposed and not attempted
)

// readinessMaxSignals bounds the structured findings of one read.
const readinessMaxSignals = 16

// omitted counts records the classifier could not classify safely and
// signals beyond readinessMaxSignals; any makes coverage partial.
type currentLogResult struct {
	outcome collectOutcome
	bytes   int64
	signals []logSignal
	omitted int
}

// logSignal is one structured finding a classifier produced from the read.
// Only a token failure is supported. expiry is set only when the line itself
// states it.
type logSignal struct {
	kind   investigation.Kind
	lineAt time.Time
	status int
	expiry investigation.Expiry
}

// readOutcome maps a collection outcome to planner evidence. Unsupported and
// failed reads, and reads the executor did not complete, are not evidence.
func (o collectOutcome) readOutcome() (investigation.ReadOutcome, bool) {
	switch o {
	case collectLines, collectTruncated:
		return investigation.ReadLines, true
	case collectEmpty:
		return investigation.ReadEmpty, true
	case collectDenied:
		return investigation.ReadDenied, true
	case collectTimeout:
		return investigation.ReadTimeout, true
	}
	return "", false
}

// A successful read or API denial requires a transport attempt.
func (r currentLogResult) requiresAttempt() bool {
	switch r.outcome {
	case collectLines, collectTruncated, collectEmpty, collectDenied:
		return true
	}
	return false
}

// valid rejects a result outside the reader contract: an unknown or
// executor-owned outcome, bytes beyond the request, too many signals, or
// signals or omissions from a read that produced no lines.
func (r currentLogResult) valid(maxBytes int64) bool {
	switch r.outcome {
	case collectLines, collectTruncated:
		if r.bytes == 0 || r.omitted < 0 {
			return false
		}
	case collectEmpty:
		return r.bytes == 0 && len(r.signals) == 0 && r.omitted == 0 && maxBytes >= 0
	case collectUnsupported, collectDenied, collectTimeout, collectFailed:
		if len(r.signals) > 0 || r.omitted != 0 {
			return false
		}
	default:
		return false
	}
	return r.bytes >= 0 && r.bytes <= maxBytes && len(r.signals) <= readinessMaxSignals
}

// Evidence IDs of executor findings. logFinding adds logFindingIDPrefix.
const (
	execReadID       = "exec-read"
	execSignalPrefix = "exec-signal-"
)

// signalDrops counts signals of an accepted read that were not admitted.
type signalDrops struct {
	unsupported int // unknown kind or expiry
	late        int // stamped after the attempt
}

// findings binds an accepted read to the pinned target: the run that the
// pre-read and post-read verifications both confirmed. Nothing is copied
// from the reader's own report of identity, and nothing is invented: the
// episode is the pinned one, unknown if the incident history is unknown.
// The unnamed context is bound explicitly. Unsupported signals are counted
// and dropped.
//
// Cutoff: the read is attempted at attemptedAt and may still receive lines
// written while it streams. A line stamped after attemptedAt is dropped and
// counted as late rather than admitted with a time beyond its collection.
// A slow node clock can place a later record before this cutoff. This
// timestamp comparison is not a causal guarantee. IDs avoid every ID in
// taken, the findings the caller already holds.
func (r currentLogResult) findings(pin readinessPin, attemptedAt time.Time, taken map[string]bool) ([]logFinding, signalDrops) {
	var drops signalDrops
	outcome, ok := r.outcome.readOutcome()
	if !ok {
		return nil, drops
	}
	base := logFinding{currentContext: pin.context == "", cluster: pin.context,
		namespace: pin.namespace, podUID: pin.podUID, container: pin.container.name,
		containerID: pin.container.containerID, episode: pin.episode, attemptedAt: attemptedAt}
	read := base
	read.id, read.kind, read.outcome = uniqueID(execReadID, taken), investigation.KindLogRead, outcome
	out := []logFinding{read}
	for i, s := range r.signals {
		switch {
		case s.kind != investigation.KindTokenFailure || !knownExpiry(s.expiry):
			drops.unsupported++
			continue
		case s.lineAt.After(attemptedAt):
			drops.late++
			continue
		}
		f := base
		f.id, f.kind = uniqueID(execSignalPrefix+strconv.Itoa(i), taken), investigation.KindTokenFailure
		f.lineAt, f.status, f.expiry = s.lineAt, s.status, s.expiry
		out = append(out, f)
	}
	return out, drops
}

// uniqueID returns id, or id with the first free numeric suffix, and marks
// it taken.
func uniqueID(id string, taken map[string]bool) string {
	candidate := id
	for n := 2; taken[candidate]; n++ {
		candidate = id + "." + strconv.Itoa(n)
	}
	taken[candidate] = true
	return candidate
}

func knownExpiry(e investigation.Expiry) bool {
	switch e {
	case investigation.ExpiryNone, investigation.ExpiryReported, investigation.ExpirySimulated:
		return true
	}
	return false
}
