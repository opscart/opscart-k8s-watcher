package logsignal

import (
	"cmp"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Evidence is what one read holds about failures beyond the observations it
// presents. It lives in memory with the diagnosis and is never serialized
// or shown: it holds counts, line numbers, times and the tokens of one
// investigation, and no text of the log.
type Evidence struct {
	Groups    []FailureGroup // in the order first reported
	Successes []Success
	Requests  []RequestGroup
	Reports   int // failure reports read, the ones no longer kept included
	Omissions Omissions
}

// RecordRef is where a record stands in the read, from 1, and its kubelet
// time, zero when unknown.
type RecordRef struct {
	Line int
	At   time.Time
}

func refTo(lines []logLine, i int) RecordRef {
	ref := RecordRef{Line: i + 1}
	if lines[i].dated {
		ref.At = lines[i].at
	}
	return ref
}

// FailureGroup counts the reports of one failure about one instance. Groups
// of one Pattern differ only by instance and are presented together.
type FailureGroup struct {
	Identity
	Pattern      Ref
	First, Last  RecordRef
	Count        int
	Workers      []WorkerCount
	OtherWorkers int // reports of further workers
	Unattributed int // reports that name no worker
	Kind         investigation.FailureKind
	Condition    investigation.Condition
	Phase        investigation.FailurePhase
	Disposition  investigation.FailureDisposition
	Uncaught     bool
	Terminal     bool // a report says that it ended the application or kept it from starting
	Warning      bool
	Vague        bool
	Contested    bool // a success concerns the same peer or instance
	Recounted    bool // earlier reports were dropped, so Count is a part
	// Observation is the one that presents the pattern, empty when none does.
	Observation string
	// Withheld: a repeated operation that no record marks as an error, in a
	// read that also reports an error. It is evidence and is not presented.
	Withheld bool
}

type WorkerCount struct {
	Worker Ref
	Count  int
	Last   RecordRef
}

// Success counts the records that state the same operation succeeding.
type Success struct {
	Identity
	First, Last RecordRef
	Count       int
}

// RequestGroup counts failed requests that differ in nothing. Observation is
// the latest one's when it is presented.
type RequestGroup struct {
	Status      int
	First, Last RecordRef
	Count       int
	Observation string
}

// Omissions count what a read recognized and does not present, and what it
// could not read. Every count is exact unless Exact is false, and is then
// the least it can be.
type Omissions struct {
	Failures       int // distinct failures recognized and not presented
	Warnings       int // repeated operations withheld beside an error
	Reports        int // reports whose group is no longer kept
	Requests       int // failed requests without an observation of their own
	RequestGroups  int // kept kinds of request that no observation presents
	RequestRecords int // failed requests whose kind is no longer kept
	Successes      int // successes beyond the index
	Unread         int // records that could not be classified
	Unexamined     int // records not examined for repeated operations
	Earlier        int // observations before an unread interval that a later failure leaves out
	Combined       int // observations left out to keep the combined case within its bound
	Exact          bool
}

// Add sums the omissions of two reads.
func (o Omissions) Add(p Omissions) Omissions {
	return Omissions{Failures: o.Failures + p.Failures, Warnings: o.Warnings + p.Warnings, Reports: o.Reports + p.Reports,
		Requests: o.Requests + p.Requests, RequestGroups: o.RequestGroups + p.RequestGroups, RequestRecords: o.RequestRecords + p.RequestRecords,
		Successes: o.Successes + p.Successes, Unread: o.Unread + p.Unread, Unexamined: o.Unexamined + p.Unexamined,
		Earlier: o.Earlier + p.Earlier, Combined: o.Combined + p.Combined, Exact: o.Exact && p.Exact}
}

// Rename follows a caller's change of the observations' IDs.
func (e *Evidence) Rename(id func(string) string) {
	for i := range e.Groups {
		if g := &e.Groups[i]; g.Observation != "" {
			g.Observation = id(g.Observation)
		}
	}
	for i := range e.Requests {
		if g := &e.Requests[i]; g.Observation != "" {
			g.Observation = id(g.Observation)
		}
	}
}

// evidence states what x kept in tokens. shown maps the patterns, and the
// first lines of the failures read outside them, to their observations.
func (x extraction) evidence(r Read, lines []logLine, shown func(failure) string) *Evidence {
	names, g := r.Identities, x.groups
	run := names.execution(r.Target)
	at := func(line int) RecordRef { return refTo(lines, line) }
	describe := func(f *failure, id identity) FailureGroup {
		cond, _ := f.condition()
		return FailureGroup{Identity: names.of(run, id), Kind: f.kind, Condition: cond, Phase: f.phase, Disposition: f.disposition,
			Uncaught: f.uncaught, Terminal: f.terminal, Warning: f.warning, Vague: f.vague, Contested: f.contested, Recounted: f.recounted}
	}
	e := &Evidence{Reports: g.reports}
	settled := map[uint64]investigation.FailureDisposition{}
	for i := range x.kept {
		settled[x.kept[i].pattern] = x.kept[i].disposition
	}
	for _, c := range g.list {
		f := &c.pattern.failure
		out := describe(f, c.id)
		out.Disposition, out.Pattern, out.Contested = settled[f.pattern], names.token(reserved(f.pattern)), c.contested
		out.First, out.Last, out.Count, out.OtherWorkers, out.Unattributed = at(c.first), at(c.last), c.count, c.others, c.unnamed
		for _, w := range c.workers {
			out.Workers = append(out.Workers, WorkerCount{names.token(w.worker), w.count, at(w.last)})
		}
		out.Observation = shown(*f)
		e.Groups = append(e.Groups, out)
	}
	for i, f := range slices.Concat(x.outside, x.withheld) {
		id := names.failureIdentity(f, "")
		out := describe(&f, id)
		out.First, out.Last, out.Count, out.Unattributed = at(f.first), at(f.end-1), f.count, f.count
		out.Contested = g.successes.concern(id)
		if out.Withheld = i >= len(x.outside); !out.Withheld {
			out.Observation = shown(f)
		}
		e.Reports += f.count
		e.Groups = append(e.Groups, out)
	}
	slices.SortStableFunc(e.Groups, func(a, b FailureGroup) int { return cmp.Compare(a.First.Line, b.First.Line) })
	for _, s := range g.successes.entries {
		e.Successes = append(e.Successes, Success{Identity: names.of(run, s.id), First: at(s.first), Last: at(s.last), Count: s.count})
	}
	e.Omissions = Omissions{Failures: x.found - len(x.failures), Warnings: len(x.withheld), Reports: g.dropped,
		Successes: g.successes.dropped, Unexamined: x.unexamined, Exact: !g.uncounted && x.unexamined == 0}
	return e
}

// addRequests states the kinds of failed request, and what observations do
// not present of them.
func (e *Evidence) addRequests(g *requestGroups, observations []investigation.Observation, lines []logLine) {
	presented := map[string]bool{}
	own := 0
	for _, o := range observations {
		if o.Code == investigation.CodeRequestFailed {
			presented[o.ID] = true
			own++
		}
	}
	for kind, k := range g.kinds {
		out := RequestGroup{Status: kind.status, First: refTo(lines, k.first), Last: refTo(lines, k.latest.line), Count: k.count}
		if presented[k.latest.o.ID] {
			out.Observation = k.latest.o.ID
		} else {
			e.Omissions.RequestGroups++
		}
		e.Requests = append(e.Requests, out)
	}
	slices.SortFunc(e.Requests, func(a, b RequestGroup) int { return a.Last.Line - b.Last.Line })
	e.Omissions.Requests, e.Omissions.RequestRecords = g.records-own, g.dropped
}
