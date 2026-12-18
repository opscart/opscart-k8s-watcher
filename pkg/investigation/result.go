package investigation

import (
	"slices"
	"strings"
)

// scopeTarget binds a result to the incident only.
func (a *assessor) scopeTarget() Target {
	s := a.in.Scope
	return Target{Cluster: s.Cluster, Namespace: s.Namespace, Workload: s.Workload,
		Episode: s.Episode}
}

// podTarget binds a result to the current pod without naming a container.
func (a *assessor) podTarget() Target {
	t := a.scopeTarget()
	t.PodUID = a.in.Pod.UID
	return t
}

// target binds a result to the current run of one container.
func (a *assessor) target(c Container) Target {
	t := a.podTarget()
	t.Container, t.Run = c.Name, c.Run
	return t
}

func (a *assessor) probeObservation(ev Evidence, t Target) Observation {
	return Observation{Code: CodeProbeFailed, Source: SourceKubeletEvent,
		Strength: StrengthObserved, EvidenceAt: ev.At, CollectedAt: ev.CollectedAt,
		Target: t, Support: []string{ev.ID}, Status: ev.Status}
}

func (a *assessor) observe(o Observation) {
	a.out.Observations = append(a.out.Observations, o)
}

// gap records a limitation once per code and support set.
func (a *assessor) gap(code GapCode, ids ...string) {
	g := Gap{Code: code, Support: sortedIDs(ids)}
	for _, x := range a.out.Gaps {
		if x.Code == g.Code && slices.Equal(x.Support, g.Support) {
			return
		}
	}
	a.out.Gaps = append(a.out.Gaps, g)
}

// unassessed records bound log evidence that this pass could not relate to an
// attributed probe failure.
func (a *assessor) unassessed(code GapCode) {
	for _, x := range append(slices.Clone(a.reads), a.tokens...) {
		a.gap(code, x.ev.ID)
	}
}

// propose returns the single next check, unless the planner budget is spent.
// The step is a proposal; nothing in this package executes it.
func (a *assessor) propose(check Check, t Target, ids ...string) StopReason {
	if a.in.Budget <= 0 {
		return StopBudget
	}
	a.out.Next = &Step{Check: check, Target: t, Support: sortedIDs(ids)}
	return StopProposed
}

// finish sets the stop reason and orders gaps independently of input order.
func (a *assessor) finish(stop StopReason) Assessment {
	a.out.Stop = stop
	slices.SortFunc(a.out.Gaps, func(x, y Gap) int {
		if c := strings.Compare(string(x.Code), string(y.Code)); c != 0 {
			return c
		}
		return slices.Compare(x.Support, y.Support)
	})
	return a.out
}

// latest returns the most recent item by its ordering time, breaking ties by
// the larger ID. Items with unknown time sort first. Callers pass items in ID
// order.
func latest(items []item) (item, bool) {
	if len(items) == 0 {
		return item{}, false
	}
	best := items[0]
	for _, x := range items[1:] {
		if !x.when.Before(best.when) {
			best = x
		}
	}
	return best, true
}

// sortedIDs returns a new sorted, deduplicated slice so results never share
// storage with the input.
func sortedIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}
