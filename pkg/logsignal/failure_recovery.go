package logsignal

import (
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Recovery by identity. A success clears a failure only when both name the
// same execution, dependency, port, operation and instance, and it was logged
// after the failure's last report. An identity that is known in part proves
// nothing, and neither does a record that was not read: both leave the state
// unknown. A word the two have in common relates nothing.
//
// Who reported the two matters only for a connection. That another worker
// finished order 77 or partition 7 shows that it is done, whoever did it. That
// another worker connected shows that the endpoint accepts connections, which
// answers a refused or timed out attempt, since workers of a pool stand in for
// each other. It does not answer a rejected credential, a worker that ended, or
// one that kept failing while others connected.

// known reports that every part that could tell two failures apart is stated.
// Execution is not among them: records of one read share it.
func (id Identity) known() bool {
	return id.Dependency > NotApplicable && id.Port != 0 && id.Operation > NotApplicable && id.Scope != Unknown
}

// clears reports that a success about s is the recovery of a failure about id.
func (id Identity) clears(s Identity) bool {
	return id.known() && id.Dependency == s.Dependency && id.Port == s.Port && id.Operation == s.Operation && id.Scope == s.Scope
}

// contradicts reports a success about the same instance on the same endpoint
// that names no operation of its own: one request with two outcomes.
func (id Identity) contradicts(s Identity) bool {
	return id.Dependency > NotApplicable && id.Dependency == s.Dependency && id.Port == s.Port &&
		id.Scope > NotApplicable && id.Scope == s.Scope && s.Operation == Unknown
}

// mayClear reports a success that no stated part tells apart from id.
func (id Identity) mayClear(s Identity) bool {
	same := func(a, b Ref) bool { return a == b || a == Unknown || b == Unknown }
	return same(id.Dependency, s.Dependency) && (id.Port == s.Port || id.Port == 0 || s.Port == 0) &&
		same(id.Operation, s.Operation) && same(id.Scope, s.Scope)
}

// recoveryEvidence is what one read holds about successes. lines are the
// last ones.
type recoveryEvidence struct {
	successes []laterSuccess
	unread    int // last record that could not be read; -1 without one
	partial   bool
}

type laterSuccess struct {
	Success
	workers []workerLine
	words   []string // of one without an identity
}

// attempter is who failed about one instance, and how.
type attempter struct {
	workers []workerCount
	others  bool // more workers failed than are counted apart
	// own: another worker's connection does not show that it would succeed.
	own   bool
	text  string   // of the first report
	names []string // its nameWords, once asked for
}

func attempterOf(c *failureGroup) attempter {
	cond, _ := c.pattern.condition()
	a := attempter{text: c.text, workers: c.workers, others: c.others > 0, own: c.amid || c.pattern.uncaught}
	switch cond {
	case investigation.ConditionDenied, investigation.ConditionUnauthenticated, investigation.ConditionExpired, investigation.ConditionInvalid, investigation.ConditionMissing:
		a.own = true
	}
	return a
}

// answered reports that the success s, which concerns what a failed at, shows
// that it works again for whoever failed. later says that s was logged after
// an unread interval, and so after every report of a.
func (a attempter) answered(s laterSuccess, later bool) bool {
	if s.Scope != NotApplicable || !a.own || len(a.workers) == 0 || len(s.workers) == 0 {
		return true
	}
	did := func(w uint64, after int) bool {
		return slices.ContainsFunc(s.workers, func(by workerLine) bool {
			return (by.worker == w || by.worker == uint64(Unknown)) && (later || by.last > after)
		})
	}
	return !a.others && !slices.ContainsFunc(a.workers, func(w workerCount) bool { return !did(w.worker, w.last) })
}

// calls reports that the failure's own report has every word by which a
// recovery without an identity names what works again.
func (a *attempter) calls(words []string) bool {
	if len(words) == 0 {
		return false
	}
	if a.names == nil {
		a.names = append([]string{""}, nameWords(a.text)...)
	}
	return !slices.ContainsFunc(words, func(w string) bool { return !slices.Contains(a.names, w) })
}

func (x *extraction) recoveries() recoveryEvidence {
	s := x.groups.successes
	out := recoveryEvidence{unread: x.cut, partial: s.dropped > 0}
	for i, e := range s.entries {
		out.successes = append(out.successes, laterSuccess{Success: Success{Identity: x.groups.names.of(x.run, e.id), Last: RecordRef{Line: e.last}, Count: e.count}, workers: s.workers[i]})
	}
	for _, u := range s.unnamed {
		out.successes = append(out.successes, laterSuccess{Success: Success{Identity: Identity{Execution: x.groups.names.token(x.run), Operation: x.groups.names.token(u.operation)}, Last: RecordRef{Line: u.last}}, words: u.words})
	}
	return out
}

// outcome is what became of a failure about one instance after its last report.
type outcome struct {
	state        investigation.RecoveryState
	open         bool // no record read could report it working
	near         bool // one that could names what it concerns in part
	contradicted bool
}

// outcomeOf judges the failure id of a, last reported at line last. own is its
// read; later are the reads after it, each beyond an unread interval. ended
// says that nothing after own is left unread.
func outcomeOf(id Identity, a attempter, last int, own recoveryEvidence, later []recoveryEvidence, ended bool) outcome {
	out := outcome{open: true}
	consider := func(s laterSuccess, sameRead bool) bool {
		// Before anything else: what another execution did says nothing of
		// this one. One that cannot be told apart may be this one, so it
		// leaves the recovery open and shows none.
		known := id.Execution > NotApplicable && s.Execution > NotApplicable
		if known && id.Execution != s.Execution {
			return false
		}
		clears := id.clears(s.Identity)
		if id.mayClear(s.Identity) {
			out.open = false
			// That another worker connected is not about this one.
			out.near = out.near || !clears && (s.Dependency > NotApplicable && s.Dependency == id.Dependency ||
				s.Scope > NotApplicable && s.Scope == id.Scope || a.calls(s.words))
		}
		if !sameRead && !known {
			return false
		}
		out.contradicted = out.contradicted || id.contradicts(s.Identity)
		return clears && a.answered(s, !sameRead)
	}
	for _, s := range own.successes {
		if s.Last.Line > last && consider(s, true) {
			return outcome{state: investigation.RecoveryRecovered}
		}
	}
	for _, r := range later {
		for _, s := range r.successes {
			if consider(s, false) {
				return outcome{state: investigation.RecoveryRecovered}
			}
		}
	}
	out.state = investigation.RecoveryUnknown
	if id.known() && out.open && ended && len(later) == 0 && own.unread <= last && !own.partial {
		out.state = investigation.RecoveryUnresolved
	}
	return out
}

// settle states what became of every failure read. A failure reported about
// several instances recovered when all of them did, and one of which part is
// no longer kept is not known to have.
func (x *extraction) settle(later []recoveryEvidence, ended bool) {
	own := x.recoveries()
	judged := map[uint64]outcome{}
	standing, recovered := map[uint64]*failureGroup{}, map[uint64]int{} // the first instance that still fails, and reports of those that work
	for _, c := range x.groups.list {
		now := outcomeOf(x.groups.names.of(x.run, c.id), attempterOf(c), c.last, own, later, ended)
		if now.state == investigation.RecoveryRecovered {
			recovered[c.pattern.key] += c.count
		} else if standing[c.pattern.key] == nil {
			standing[c.pattern.key] = c
		}
		if was, seen := judged[c.pattern.key]; seen {
			now = was.and(now)
		}
		judged[c.pattern.key] = now
	}
	for i := range x.kept {
		if f := &x.kept[i]; f.pattern != 0 {
			now := judged[f.pattern]
			if now.state == investigation.RecoveryRecovered && x.partlyDropped(f.pattern) {
				now = outcome{state: investigation.RecoveryUnknown}
			}
			f.became(now)
			if c, n := standing[f.pattern], recovered[f.pattern]; n > 0 && c != nil {
				f.narrow(c, x.groups.patterns[f.pattern].count-n)
			}
		}
	}
	for _, list := range [][]failure{x.kept, x.withheld} {
		for i := range list {
			if f := &list[i]; f.pattern == 0 {
				id := x.groups.names.of(x.run, x.groups.names.failureIdentity(*f, ""))
				f.became(outcomeOf(id, attempter{text: f.selected}, f.end-1, own, later, ended))
			}
		}
	}
}

// partlyDropped reports that a group of the pattern key is no longer kept.
func (x *extraction) partlyDropped(key uint64) bool {
	p := x.groups.patterns[key]
	return p == nil || p.incomplete
}

// and is the outcome of a failure about two instances.
func (a outcome) and(b outcome) outcome {
	recovered := func(o outcome) bool { return o.state == investigation.RecoveryRecovered }
	switch {
	case recovered(a):
		return b
	case recovered(b):
		return a
	}
	out := outcome{state: investigation.RecoveryUnknown, open: a.open || b.open, near: a.near && b.near, contradicted: a.contradicted && b.contradicted}
	if a.state == investigation.RecoveryUnresolved || b.state == investigation.RecoveryUnresolved {
		out.state = investigation.RecoveryUnresolved
	}
	return out
}

// became records an outcome. What the report itself says of the failure,
// that it was expected or simulated, stands beside it.
func (f *failure) became(o outcome) {
	f.recovery, f.open, f.near, f.contradicted = o.state, o.open, o.near, o.contradicted
	if o.state == investigation.RecoveryRecovered && f.disposition == investigation.DispositionNone && f.phase != investigation.PhaseShutdown {
		f.disposition = investigation.DispositionRecovered
	}
}

// narrow leaves in f only the instances that did not recover: c is the first
// of them, and count their reports. Otherwise the failure would be shown by an
// instance that works again.
func (f *failure) narrow(c *failureGroup, count int) {
	if f.count = max(count, 1); f.first != c.first {
		f.first, f.at, f.selected = c.first, c.at, c.text
		f.stated, f.wrapper, f.context = "", "", []string{c.text}
	}
	if count == c.count { // no other instance still fails
		f.end, f.last = c.last+1, c.until
	}
}

// Relate states what became of each failure in reads, the segments of one log
// in order, each separated from the next by records that were not read. A
// success after such an interval still follows every failure before it, so it
// may show a recovery; the interval itself never shows one, nor that a failure
// lasted. ended says that the last read holds the log's last record.
func Relate(reads []*Examination, ended bool) {
	evidence := make([]recoveryEvidence, len(reads))
	for i, r := range reads {
		evidence[i] = r.x.recoveries()
	}
	stopped := reads[len(reads)-1].read.Ending == EndingFailed || reads[len(reads)-1].read.Ending == EndingStopped
	for i, r := range reads {
		// The same run went on: another one's work or end shows nothing of it.
		same := func(later *Examination) bool { return r.x.run > uint64(NotApplicable) && r.x.run == later.x.run }
		r.x.outlived = i < len(reads)-1 && (stopped && same(reads[len(reads)-1]) ||
			slices.ContainsFunc(reads[i+1:], func(later *Examination) bool { return same(later) && later.x.worked }))
		r.x.settle(slices.Clip(evidence[i+1:]), ended && i == len(reads)-1)
	}
}
