package investigation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
)

// item is an evidence item bound to a container in the current pod.
type item struct {
	ev    Evidence
	c     Container
	when  time.Time // event or line time; attempt time for a log read
	match runMatch
}

type assessor struct {
	in           Input
	out          Assessment
	probes       []item
	unattributed []item
	tokens       []item
	reads        []item
	runbooks     []Evidence
}

// Assess applies the readiness-probe strategy to one incident target. It
// reports what the current evidence supports, records every gap, and proposes
// at most one check. It never asserts a cause, a credential expiry or that a
// documented dependency is failing. Equal input yields equal output; the input
// is not modified. A foreign cluster rejects the whole input.
func Assess(ctx context.Context, in Input) (Assessment, error) {
	if err := validate(in); err != nil {
		return Assessment{}, err
	}
	a := &assessor{in: in}
	a.out = Assessment{AssessedAt: in.Now, Target: a.scopeTarget()}
	// Interruption is reported as such. It is no evidence that the cluster's
	// acquisition is stale.
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return a.finish(StopDeadline), nil
		}
		return a.finish(StopCanceled), nil
	}
	if !in.Scope.Episode.Known() {
		a.gap(GapHistoryMissing)
	}
	if in.Access.Stale {
		a.gap(GapStale, in.Pod.ID)
		return a.finish(StopStale), nil
	}
	if in.Access.LogsDisabled {
		a.gap(GapLogsDisabled)
	}
	evidence := slices.Clone(in.Evidence)
	slices.SortFunc(evidence, func(x, y Evidence) int { return strings.Compare(x.ID, y.ID) })
	for _, ev := range evidence {
		a.classify(ev)
	}
	return a.finish(a.assess()), nil
}

// classify binds one item or records why it cannot support this target.
// Acquisition scope and identity are checked before any kind-specific rule.
func (a *assessor) classify(ev Evidence) {
	switch ev.Kind {
	case KindRunbook:
		if gap, ok := bindRunbook(a.in, ev); !ok {
			a.gap(gap, ev.ID)
		} else {
			a.runbooks = append(a.runbooks, ev)
		}
		return
	case KindReadinessProbe, KindTokenFailure, KindLogRead:
	default:
		a.gap(GapUnsupported, ev.ID)
		return
	}
	if gap, ok := bindPod(a.in, ev); !ok {
		a.gap(gap, ev.ID)
		return
	}
	switch ev.Kind {
	case KindReadinessProbe:
		a.classifyProbe(ev)
	case KindLogRead:
		a.classifyRead(ev)
	default:
		a.classifyToken(ev)
	}
}

// classifyProbe binds a kubelet probe event. Kubernetes events carry no
// runtime ID, so an event timed at or after the current start binds to it.
func (a *assessor) classifyProbe(ev Evidence) {
	c, ok := probeContainer(a.in.Pod, ev)
	switch {
	case !ok && ev.Container != "":
		a.gap(GapOtherTarget, ev.ID)
		return
	case !ok:
		a.unattributed = append(a.unattributed, item{ev: ev, when: ev.At})
		a.gap(GapUnattributed, ev.ID)
		return
	}
	match, gap := bindRun(c.Run, ev.ContainerID, ev.At)
	if match == runExcluded {
		a.gap(gap, ev.ID)
		return
	}
	a.probes = append(a.probes, item{ev, c, ev.At, match})
}

// classifyToken binds an application-reported token failure. Only a matching
// container ID confirms its run; a line merely timed after the start is
// reported with an unconfirmed run and is never correlated.
func (a *assessor) classifyToken(ev Evidence) {
	c, ok := a.named(ev)
	if !ok {
		return
	}
	if ev.Status != 401 {
		a.gap(GapUnsupported, ev.ID)
		return
	}
	match, gap := bindRun(c.Run, ev.ContainerID, ev.At)
	if match == runExcluded {
		a.gap(gap, ev.ID)
		return
	}
	if match == runByTime {
		a.gap(GapRunUnconfirmed, ev.ID)
	}
	a.tokens = append(a.tokens, item{ev, c, ev.At, match})
}

// named resolves the container an item names.
func (a *assessor) named(ev Evidence) (Container, bool) {
	if ev.Container == "" {
		a.gap(GapUnknownName, ev.ID)
		return Container{}, false
	}
	c, ok := container(a.in.Pod, ev.Container)
	if !ok {
		a.gap(GapOtherTarget, ev.ID)
	}
	return c, ok
}

// assess reports the observations and chooses the next check or stop reason.
func (a *assessor) assess() StopReason {
	for _, ev := range a.runbooks {
		a.observe(Observation{Code: CodeDependencyDoc, Source: SourceRunbook,
			Strength: StrengthDocumented, EvidenceAt: ev.At, CollectedAt: ev.CollectedAt,
			Target: a.scopeTarget(), Support: []string{ev.ID}})
	}
	probe, ok := latest(a.probes)
	if !ok {
		return a.assessUnattributed()
	}
	c := probe.c
	a.out.Target = a.target(c)
	for _, p := range a.probes {
		if p.c.Name != c.Name {
			a.gap(GapOtherContainer, p.ev.ID)
		}
	}
	a.observeState(c)
	a.observe(a.probeObservation(probe.ev, a.target(c)))
	state := a.logState(c.Name)
	if state.token != nil && a.proximate(probe, *state.token) {
		return a.propose(CheckIdentityProvider, a.target(c), state.token.ev.ID, probe.ev.ID)
	}
	if a.canRead(c, state) {
		return a.proposeRead(c, probe.ev.ID)
	}
	if !c.Running {
		a.gap(GapNotRunning, a.in.Pod.ID)
		return StopNotRunning
	}
	support := []string{probe.ev.ID}
	if state.empty != "" {
		support = append(support, state.empty)
	}
	for _, ev := range a.runbooks {
		support = append(support, ev.ID)
	}
	return a.propose(CheckReadinessDep, a.target(c), support...)
}

// assessUnattributed handles a probe event that names no container in a
// multi-container pod. The event stays pod-scoped. A read target may still be
// chosen for a current log read, but its evidence is never correlated with the
// event.
func (a *assessor) assessUnattributed() StopReason {
	probe, ok := latest(a.unattributed)
	if !ok {
		a.gap(GapNoProbe)
		a.unassessed(GapNoProbe)
		return StopNoSupport
	}
	a.out.Target = a.podTarget()
	a.observe(a.probeObservation(probe.ev, a.podTarget()))
	c, ok := a.readTarget()
	if !ok {
		a.unassessed(GapUnattributed)
		return StopAmbiguous
	}
	a.observeState(c)
	state := a.logState(c.Name)
	// The event remains valid at pod scope. It cannot justify a log read
	// from a candidate whose present run started after the event.
	if !probe.ev.At.IsZero() && probe.ev.At.Before(c.Run.StartedAt) {
		a.gap(GapBeforeCandidate, probe.ev.ID, a.in.Pod.ID)
		return StopAmbiguous
	}
	if a.canRead(c, state) {
		return a.proposeRead(c, probe.ev.ID)
	}
	return StopAmbiguous
}

// readTarget chooses whose log to read for a pod-scoped event: the operator's
// selection, else the only unready container. Either is a candidate only. An
// unknown selection is reported rather than replaced by the candidate.
func (a *assessor) readTarget() (Container, bool) {
	if a.in.Selected != "" {
		c, ok := container(a.in.Pod, a.in.Selected)
		if !ok {
			a.gap(GapNoSelection)
		}
		return c, ok
	}
	var unready []Container
	for _, c := range a.in.Pod.Containers {
		if !c.Ready {
			unready = append(unready, c)
		}
	}
	if len(unready) != 1 {
		return Container{}, false
	}
	return unready[0], true
}

func (a *assessor) observeState(c Container) {
	if c.Running && !c.Ready {
		a.observe(Observation{Code: CodeRunningUnready, Source: SourcePodStatus,
			Strength: StrengthObserved, EvidenceAt: a.in.Pod.CollectedAt,
			CollectedAt: a.in.Pod.CollectedAt, Target: a.target(c),
			Support: []string{a.in.Pod.ID}})
	}
}

// proximate reports the probe failure and token failure of one run as close in
// time. That requires a token confirmed by container ID, a configured window
// and both timestamps. Proximity is correlation only, so a cause is always
// recorded as unverified.
func (a *assessor) proximate(probe, token item) bool {
	if token.match != runByID {
		return false // recorded as run_not_confirmed when classified
	}
	ids := []string{probe.ev.ID, token.ev.ID}
	switch {
	case a.in.Window == 0:
		a.gap(GapWindowUnset, ids...)
		return false
	case probe.ev.At.IsZero() || token.ev.At.IsZero():
		a.gap(GapUnknownTime, ids...)
		return false
	}
	interval := probe.ev.At.Sub(token.ev.At).Abs()
	if interval > a.in.Window {
		a.gap(GapOutsideWindow, ids...)
		return false
	}
	a.observe(Observation{
		Code:        CodeFailuresProximate,
		Source:      SourceDerived,
		Strength:    StrengthCorrelated,
		EvidenceAt:  latestKnown(probe.ev.At, token.ev.At),
		CollectedAt: latestKnown(probe.ev.CollectedAt, token.ev.CollectedAt),
		Target:      a.target(probe.c),
		Support:     sortedIDs(ids),
		Interval:    interval,
	})
	a.gap(GapCauseUnverified, ids...)
	return true
}
