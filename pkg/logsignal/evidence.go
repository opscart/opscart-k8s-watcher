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
	// Recovery is what the lines read show after the failure's last report, of
	// the whole Pattern.
	Recovery investigation.RecoveryState
	// Withheld: a repeated operation that no record marks as an error, in a
	// read that also reports an error. It is presented only when a selection
	// cites it.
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

// evidence states what the read kept in tokens. shown are the observations of
// the candidates that have one.
func (e *Examination) evidence(shown map[int]string) *Evidence {
	x, g := &e.x, e.x.groups
	names := g.names
	at := func(line int) RecordRef { return e.records[line] }
	describe := func(f *failure, id identity) FailureGroup {
		cond, _ := f.condition()
		return FailureGroup{Identity: names.of(x.run, id), Kind: f.kind, Condition: cond, Phase: f.phase, Disposition: f.disposition,
			Uncaught: f.uncaught, Terminal: f.terminal, Warning: f.warning, Vague: f.vague, Contested: f.contested, Recounted: f.recounted,
			Recovery: f.recovery}
	}
	out := &Evidence{Reports: g.reports}
	settled := map[uint64]int{}
	for i, f := range x.kept {
		if f.pattern != 0 {
			settled[f.pattern] = i
		}
	}
	for _, c := range g.list {
		i := settled[c.pattern.pattern]
		group := describe(&x.kept[i], c.id)
		group.Pattern, group.Contested, group.Observation = names.token(reserved(c.pattern.pattern)), c.contested, shown[i]
		group.First, group.Last, group.Count, group.OtherWorkers, group.Unattributed = at(c.first), at(c.last), c.count, c.others, c.unnamed
		for _, w := range c.workers {
			group.Workers = append(group.Workers, WorkerCount{names.token(w.worker), w.count, at(w.last)})
		}
		out.Groups = append(out.Groups, group)
	}
	presented, warnings := 0, 0
	for i := range len(x.kept) + len(x.withheld) {
		f := e.candidate(i)
		withheld := i >= len(x.kept)
		switch {
		case shown[i] != "" && withheld:
			warnings++
		case shown[i] != "":
			presented++
		}
		if f.pattern != 0 {
			continue
		}
		id := names.failureIdentity(f, "")
		group := describe(&f, id)
		group.First, group.Last, group.Count, group.Unattributed = at(f.first), at(f.end-1), f.count, f.count
		group.Contested, group.Withheld, group.Observation = g.successes.concern(id), withheld, shown[i]
		out.Reports += f.count
		out.Groups = append(out.Groups, group)
	}
	slices.SortStableFunc(out.Groups, func(a, b FailureGroup) int { return cmp.Compare(a.First.Line, b.First.Line) })
	for _, s := range g.successes.entries {
		out.Successes = append(out.Successes, Success{Identity: names.of(x.run, s.id), First: at(s.first), Last: at(s.last), Count: s.count})
	}
	out.Omissions = Omissions{Failures: x.found - presented, Warnings: len(x.withheld) - warnings, Reports: g.dropped,
		Successes: g.successes.dropped, Unread: e.unread, Unexamined: x.unexamined, Exact: !g.uncounted && x.unexamined == 0}
	return out
}

// addRequests states the kinds of failed request, and what observations do
// not present of them.
func (e *Evidence) addRequests(g *requestGroups, observations []investigation.Observation, records []RecordRef) {
	presented := map[string]bool{}
	own := 0
	for _, o := range observations {
		if o.Code == investigation.CodeRequestFailed {
			presented[o.ID] = true
			own++
		}
	}
	for kind, k := range g.kinds {
		out := RequestGroup{Status: kind.status, First: records[k.first], Last: records[k.latest.line], Count: k.count}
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
