package investigation

import "slices"

// Selection decides which of the failures one log read reports an operator
// should investigate first, or that the evidence does not say. It reads every
// failure the read kept, before any limit on what is presented, and only
// structure: no exception, product, service or operation is known by name.
// It is independent of certainty, recovery, phase and Kubernetes impact.

// SelectionResult is the outcome of a selection.
type SelectionResult string

const (
	SelectionSelected     SelectionResult = "selected"     // one failure leads
	SelectionAmbiguous    SelectionResult = "ambiguous"    // several independent failures, and nothing supported separates them
	SelectionInsufficient SelectionResult = "insufficient" // the evidence supports no failure as the primary one
	SelectionQuiet        SelectionResult = "quiet"        // no failure warrants surfacing under the observed conditions
)

// SelectionReason is what set the selected failure apart, or why none was.
type SelectionReason string

const (
	ReasonOnlyCandidate SelectionReason = "only_candidate"
	ReasonSpecific      SelectionReason = "specific"       // the others name no operation, condition or exception
	ReasonExplained     SelectionReason = "explained"      // the others say what failed and not why
	ReasonTerminal      SelectionReason = "terminal"       // its record says it is fatal or unhandled, or kept the application from starting
	ReasonLastOutput    SelectionReason = "last_output"    // the run failed right after it, and no record explains that
	ReasonStanding      SelectionReason = "standing"       // a later success could concern each of the others
	ReasonCorroborated  SelectionReason = "corroborated"   // the container's specification independently agrees with it
	ReasonBlockedWork   SelectionReason = "blocked_work"   // its report shows the application's own work waiting for what it could not get
	ReasonPersistent    SelectionReason = "persistent"     // it kept failing after the last report of every other
	ReasonContradicted  SelectionReason = "contradicted"   // the log also reports the same request succeeding
	ReasonSimulated     SelectionReason = "simulated"      // only a drill or an injected fault was reported
	ReasonStopping      SelectionReason = "while_stopping" // only failures of the shutdown were reported
	ReasonUnconfirmed   SelectionReason = "not_confirmed"  // reported, but not shown to stand
	ReasonNoCandidate   SelectionReason = "no_candidate"
	ReasonAccounted     SelectionReason = "accounted_for" // each recovered, was handled or was simulated
)

// RecoveryState is what the lines read show of a failure after its last
// report. Empty is not assessed.
type RecoveryState string

const (
	RecoveryRecovered  RecoveryState = "recovered"        // the same operation, on the same endpoint and instance, succeeded later
	RecoveryUnresolved RecoveryState = "unresolved"       // everything after it was read, and holds no such success
	RecoveryUnknown    RecoveryState = "recovery_unknown" // part of what followed was not read, or its identity is incomplete
)

const (
	maxCitedFailures = 3 // failures one selection cites
	repeatedReports  = 3 // reports that make a failure repeated
)

// FailureCandidate is one failure of a read, in structured values. Dependency,
// Operation, Scope, Work and Statement are tokens that only this comparison
// understands; zero is unknown and one says that the failure has no such part.
type FailureCandidate struct {
	Segment     int // the contiguous part of the log it was last reported in
	First, Last int // its first and last line there
	Count       int
	Condition   Condition
	Phase       FailurePhase
	Disposition FailureDisposition
	Recovery    RecoveryState

	Exception, Outer, Inner, Code string
	Dependency, Operation         uint32
	Port                          uint16
	Scope                         uint32   // the named instance, such as partition 7
	Work                          uint32   // the operation with its object, unless it only serves other work
	Statement                     uint32   // the message
	Chain                         []uint32 // the messages it was raised through, when Outer or Inner is known

	// Restates: the report says nothing of its own of the failure except
	// Code, which another report explains.
	Restates bool

	Vague       bool // names no operation, condition or exception
	Unexplained bool // gives no reason: no condition, exception, code or clause that states one
	Warning     bool
	Unmarked    bool // its record has no level
	Repeated    bool // an operation no record marks as an error kept failing
	Open        bool // no later record read could report it working, whatever its identity leaves open
	Near        bool // one that could names what it concerns in part, such as its host without the port
	Uncaught    bool
	// Terminal: its record says that it is fatal or unhandled, or kept the
	// application from starting. That it was reported during startup does not.
	Terminal bool
	// Closing: no record marks it as an error. It is what a run that failed
	// printed last, which says when it was reported and not what it ended.
	Closing      bool
	Bare         bool // it names neither a reason nor what failed: "Application failed to start"
	Continued    bool // ordinary work was logged after its last report
	Accompanied  bool // ordinary work was logged between its first and its last report
	Blocked      bool // its report shows work waiting for a resource it could not get
	Contradicted bool // a later record reports the same request accepted
	Corroborated bool // the pod's specification agrees with it

	// Key is the environment variable the report says is missing, for the
	// caller to compare with the specification. It is never presented.
	Key string
}

// Selected is the outcome of SelectFailure. Cited are indexes of the
// candidates, the selected one first, then others an operator should know of.
type Selected struct {
	Result   SelectionResult
	Reason   SelectionReason
	Cited    []int
	Eligible int // candidates that could have led, in the part of the log that leads
	Earlier  int // candidates that could have led, before an unread interval
	Aside
}

// Aside counts the failures that did not compete, by why.
type Aside struct {
	Recovered int // the same operation succeeded later
	Handled   int // the report says it was expected or handled
	Simulated int // the report marks it as a drill or an injected fault
	Cleanup   int // reported while the application stopped
	Unproven  int // reported, and not shown to stand under the observed conditions
}

// SelectFailure selects among every failure of one read. healthy says that
// Kubernetes reports the run as ready and working: there, only a failure that
// keeps being reported is surfaced, as a degraded operation.
//
// A failure can lead when it stood, is specific, belongs to no shutdown and is
// contradicted by nothing. That its recovery is unknown neither keeps it from
// leading nor shows that it matters now. Without one that can, a drill or a
// shutdown failure of a run that is not well is cited for what it is, and never
// concluded. Of several, the ones after the last unread interval come first
// (competing). Then, in order: a record that names it as what ended the
// application, that it is specific and says why it failed, that no later
// success names part of what it concerns, independent corroboration, a report
// that shows work blocked on it, and persistence past the last report of every
// other while nothing else worked. Neither its place in the log nor how often
// it was reported decides by itself. What is left is ambiguous.
func SelectFailure(all []FailureCandidate, healthy bool) Selected {
	out := Selected{Result: SelectionQuiet, Reason: ReasonNoCandidate}
	open := false
	var eligible, contradicted, simulated, stopping []int
	for i, c := range all {
		switch {
		case c.Disposition == DispositionRecovered || c.Recovery == RecoveryRecovered:
			out.Recovered++
		case c.Disposition == DispositionSimulated:
			out.Simulated++
			simulated = append(simulated, i)
		case c.Disposition != DispositionNone:
			out.Handled++
		case c.Phase == PhaseShutdown:
			out.Cleanup++
			stopping = append(stopping, i)
		case c.Contradicted:
			if len(contradicted) > 0 && all[contradicted[0]].Segment < c.Segment {
				contradicted = nil // the newest segment's
			}
			contradicted = append(contradicted, i)
		case c.stands(healthy):
			eligible = append(eligible, i)
		default:
			out.Unproven++
			open = true
		}
	}
	if len(eligible) == 0 {
		switch {
		case len(contradicted) > 0:
			out.Result, out.Reason = SelectionInsufficient, ReasonContradicted
			out.Cited = contradicted[:min(len(contradicted), maxCitedFailures)]
		case healthy && open:
			out.Reason = ReasonUnconfirmed
		case open:
			out.Result, out.Reason = SelectionInsufficient, ReasonUnconfirmed
		case !healthy && len(simulated) > 0:
			// Nothing else accounts for a run that is not well, so the operator
			// should know of the drill. It is cited, not concluded.
			out.Result, out.Reason, out.Cited = SelectionInsufficient, ReasonSimulated, simulated[:1]
		case !healthy && len(stopping) > 0:
			out.Result, out.Reason, out.Cited = SelectionInsufficient, ReasonStopping, stopping[:1]
		case len(all) > 0:
			out.Reason = ReasonAccounted
		case !healthy:
			out.Result = SelectionInsufficient
		}
		return out
	}
	recent := competing(all, eligible)
	out.Eligible, out.Earlier = len(recent), len(eligible)-len(recent)
	lead, reason := separate(all, recent)
	stories := independent(all, lead)
	out.Result, out.Reason, out.Cited = SelectionSelected, reason, stories
	if len(stories) > 1 {
		out.Result, out.Reason, out.Eligible = SelectionAmbiguous, "", len(stories)
	}
	if out.Result == SelectionSelected {
		var same []int // reports of the one that leads
		for _, joined := range joinedReports(all, recent) {
			if slices.Contains(joined, stories[0]) {
				same = slices.DeleteFunc(joined, func(i int) bool { return conflicting(&all[i], &all[stories[0]]) })
			}
		}
		for _, i := range recent { // other errors an operator should know of
			if !all[i].Warning && !slices.Contains(same, i) && !slices.ContainsFunc(out.Cited, func(j int) bool { return related(&all[i], &all[j]) }) {
				out.Cited = append(out.Cited, i)
			}
		}
	}
	out.Cited = out.Cited[:min(len(out.Cited), maxCitedFailures)]
	return out
}

// competing are the candidates of the newest segment that has one, and those
// before an unread interval that being older does not set aside. Ordinary work
// after a failure shows that the application went on, so a newer failure is the
// better account of its state. Without any, nothing supports that. What the
// container's specification agrees with is as true now as it was then.
func competing(all []FailureCandidate, eligible []int) []int {
	newest := 0
	for _, i := range eligible {
		newest = max(newest, all[i].Segment)
	}
	recent := slices.DeleteFunc(slices.Clone(eligible), func(i int) bool { return all[i].Segment != newest })
	var out []int
	for _, i := range eligible {
		c := &all[i]
		if c.Segment != newest && (c.Continued && !c.Corroborated || slices.ContainsFunc(recent, func(j int) bool { return related(c, &all[j]) })) {
			continue
		}
		out = append(out, i)
	}
	return out
}

// stands reports whether c can lead. A failure that a later success names in
// part is contradicted in part, and stands only if it ended something. A
// success that names nothing says nothing about c in particular. A warning is
// routine unless it keeps being logged. In an application that Kubernetes sees
// working, so is any failure that is not repeated or that any later success may
// concern: there the state of the container is evidence too.
func (c FailureCandidate) stands(healthy bool) bool {
	if healthy && (c.Count < repeatedReports || c.Vague || !c.Open) {
		return false
	}
	return c.Terminal || c.Uncaught || c.Closing || !c.Near && (c.Repeated || !c.Warning)
}

// ended reports a record that names c as terminal, unless the application did
// ordinary work after it: then a thread ended at most.
func (c FailureCandidate) ended() bool { return (c.Terminal || c.Uncaught) && !c.Continued }

// separate narrows the candidates in from by each supported signal in turn.
// reason is the last one that decided anything.
func separate(all []FailureCandidate, from []int) ([]int, SelectionReason) {
	reason := ReasonOnlyCandidate
	narrow := func(why SelectionReason, has func(FailureCandidate) bool) {
		kept := slices.DeleteFunc(slices.Clone(from), func(i int) bool { return !has(all[i]) })
		if len(kept) > 0 && len(kept) < len(from) {
			from, reason = kept, why
		}
	}
	narrow(ReasonTerminal, func(c FailureCandidate) bool { return c.ended() && !c.Bare })
	narrow(ReasonLastOutput, func(c FailureCandidate) bool { return c.Closing })
	narrow(ReasonSpecific, func(c FailureCandidate) bool { return !c.Vague })
	narrow(ReasonExplained, func(c FailureCandidate) bool { return !c.Unexplained })
	narrow(ReasonTerminal, func(c FailureCandidate) bool { return c.ended() })
	narrow(ReasonStanding, func(c FailureCandidate) bool { return !c.Near })
	narrow(ReasonCorroborated, func(c FailureCandidate) bool { return c.Corroborated })
	narrow(ReasonBlockedWork, func(c FailureCandidate) bool { return c.Blocked })
	if i, ok := persistent(all, from); ok && len(from) > 1 {
		return []int{i}, ReasonPersistent
	}
	return from, reason
}

// persistent finds the one failure with a stated condition that kept being
// reported after the last report of every other candidate, none of which did
// the same. That is what repetition adds: how often alone separates nothing.
// While the application did other work between its reports, that it went on
// failing says no more than that it is retried: it may be in the background.
func persistent(all []FailureCandidate, from []int) (int, bool) {
	found := -1
	for _, i := range from {
		c := all[i]
		if c.Count >= repeatedReports && c.Condition != ConditionNone && c.Recovery != RecoveryRecovered {
			if found >= 0 {
				return 0, false
			}
			found = i
		}
	}
	return found, found >= 0 && !all[found].Accompanied && !slices.ContainsFunc(from, func(i int) bool {
		return i != found && (all[i].Segment > all[found].Segment || all[i].Segment == all[found].Segment && all[i].Last >= all[found].Last)
	})
}

// FailureSelection is the selection of one read, by the observations that
// present its candidates. Cited follows Selected.Cited.
type FailureSelection struct {
	Read     string
	Result   SelectionResult
	Reason   SelectionReason
	Cited    []string
	Eligible int
	Earlier  int
	Aside
}

func (s FailureSelection) valid(evidence map[string]Observation) bool {
	switch s.Result {
	case SelectionSelected:
		if len(s.Cited) == 0 {
			return false
		}
	case SelectionAmbiguous:
		if len(s.Cited) < 2 {
			return false
		}
	case SelectionInsufficient, SelectionQuiet:
	default:
		return false
	}
	if len(s.Cited) > maxCitedFailures || min(s.Eligible, s.Earlier, s.Recovered, s.Handled, s.Simulated, s.Cleanup, s.Unproven) < 0 {
		return false
	}
	cited, ok := resolve(s.Cited, evidence)
	return ok && !slices.ContainsFunc(cited, func(o Observation) bool {
		return o.Code != CodeApplicationFailure || !slices.Contains(o.Support, s.Read)
	})
}

// selection is the one made for read from everything it kept, else one made
// from the observations of it in the case, which is all a case built without
// a log reader holds.
func (c Case) selection(read string, obs []Observation) FailureSelection {
	if i := slices.IndexFunc(c.Selections, func(s FailureSelection) bool { return s.Read == read }); i >= 0 {
		return c.Selections[i]
	}
	candidates := make([]FailureCandidate, len(obs))
	dated := !slices.ContainsFunc(obs, func(o Observation) bool { return o.Detail.Failure.LastAt.IsZero() })
	for i, o := range obs {
		candidates[i] = candidateOf(o, i)
		if dated { // their order, when it is known, tells which was reported last
			candidates[i].Last = int(o.Detail.Failure.LastAt.UnixNano())
		}
	}
	s := SelectFailure(candidates, c.working(obs[0].Target))
	return s.For(read, func(i int) string { return obs[i].ID })
}

// For names the candidates of s by the observations that present them.
func (s Selected) For(read string, id func(int) string) FailureSelection {
	out := FailureSelection{Read: read, Result: s.Result, Reason: s.Reason, Eligible: s.Eligible, Earlier: s.Earlier, Aside: s.Aside}
	for _, i := range s.Cited {
		out.Cited = append(out.Cited, id(i))
	}
	return out
}

// working reports that Kubernetes shows t's run ready and no probe of it
// failing.
func (c Case) working(t Target) bool {
	return c.readyRun(t) != nil && !c.LivenessFailing(t)
}

// readyRun is the status that shows t's run ready.
func (c Case) readyRun(t Target) *Observation {
	i := slices.IndexFunc(c.Evidence, func(o Observation) bool {
		return o.Code == CodeRunningReady && o.Target.PodUID == t.PodUID && o.Target.Container == t.Container &&
			o.Target.Run.ContainerID != "" && o.Target.Run.ContainerID == t.Run.ContainerID
	})
	if i < 0 {
		return nil
	}
	return &c.Evidence[i]
}

// LivenessFailing reports that the kubelet saw t's run fail its liveness probe,
// which a ready status does not exclude. An event names the pod and container
// but no run, and outlives the one it is about, so one last seen before this
// run started is an earlier one's. Without either time that is not known, and
// the event counts.
func (c Case) LivenessFailing(t Target) bool {
	started := t.Run.StartedAt
	if ready := c.readyRun(t); ready != nil && started.IsZero() {
		started = ready.Target.Run.StartedAt
	}
	return slices.ContainsFunc(c.Evidence, func(o Observation) bool {
		return o.Code == CodeLivenessFailed && o.Target.PodUID == t.PodUID && o.Target.Container == t.Container &&
			(started.IsZero() || o.EvidenceAt.IsZero() || !o.EvidenceAt.Before(started))
	})
}

func candidateOf(o Observation, line int) FailureCandidate {
	d, f := o.Detail, o.Detail.Failure
	return FailureCandidate{First: line, Last: line, Count: max(d.Count, 1), Condition: f.Condition, Phase: f.Phase,
		Disposition: f.Disposition, Recovery: f.Recovery, Exception: d.Exception, Outer: f.Outer, Inner: f.Inner, Code: d.Reason,
		Vague: f.Vague && !f.Unlabelled, Warning: f.Warning, Unmarked: f.Unmarked, Repeated: f.Repeated, Uncaught: f.Uncaught, Continued: f.Continued,
		Terminal: f.Terminal || f.Uncaught, Closing: f.Unlabelled, Blocked: f.Blocked, Contradicted: f.Contradicted,
		Open: f.Open || f.Recovery == ""}
}

// observations are the observations a selection cites, in its order.
func (s FailureSelection) observations(obs []Observation) []Observation {
	var out []Observation
	for _, id := range s.Cited {
		if i := slices.IndexFunc(obs, func(o Observation) bool { return o.ID == id }); i >= 0 {
			out = append(out, obs[i])
		}
	}
	return out
}
