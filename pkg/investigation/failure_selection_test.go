package investigation

import (
	"slices"
	"testing"
	"time"
)

// stood is a specific, marked failure that nothing later speaks about.
func stood(line int, edit func(*FailureCandidate)) FailureCandidate {
	c := FailureCandidate{First: line, Last: line, Count: 1, Condition: ConditionRefused, Recovery: RecoveryUnresolved, Open: true,
		Dependency: uint32(line + 10), Operation: 5}
	if edit != nil {
		edit(&c)
	}
	return c
}

func repeated(c *FailureCandidate) { c.Count, c.Last = 20, c.First+100 }

func TestSelectFailure(t *testing.T) {
	plain := func(line int) FailureCandidate { return stood(line, nil) }
	for name, tc := range map[string]struct {
		all     []FailureCandidate
		healthy bool
		result  SelectionResult
		reason  SelectionReason
		cited   []int
	}{
		"nothing reported, not well": {nil, false, SelectionInsufficient, ReasonNoCandidate, nil},
		"nothing reported, healthy":  {nil, true, SelectionQuiet, ReasonNoCandidate, nil},
		"one":                        {[]FailureCandidate{plain(1)}, false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"two that nothing separates": {[]FailureCandidate{plain(1), plain(2)}, false, SelectionAmbiguous, "", []int{0, 1}},
		"a vague one does not compete": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Vague, c.Condition = true, "" }), plain(2)},
			false, SelectionSelected, ReasonSpecific, []int{1, 0}},
		"one that gives no reason does not compete": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Unexplained, c.Condition = true, "" }), plain(2)},
			false, SelectionSelected, ReasonExplained, []int{1, 0}},
		"what ended the application leads over one logged before it": {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) { c.Terminal = true })},
			false, SelectionSelected, ReasonTerminal, []int{1, 0}},
		"handled, then worked on, is not what ended it": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Terminal, c.Continued = true, true }), plain(2)},
			false, SelectionAmbiguous, "", []int{0, 1}},
		"blocked work leads over a repeated rival": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Blocked = true }), stood(2, repeated)},
			false, SelectionSelected, ReasonBlockedWork, []int{0, 1}},
		"an abort leads over blocked work": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Blocked = true }), stood(2, func(c *FailureCandidate) { c.Terminal = true })},
			false, SelectionSelected, ReasonTerminal, []int{1, 0}},
		"corroborated": {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) { c.Corroborated = true })},
			false, SelectionSelected, ReasonCorroborated, []int{1, 0}},
		"a terminal record without known words leads over a specific failure": {[]FailureCandidate{stood(1, repeated), stood(200, func(c *FailureCandidate) { c.Terminal, c.Vague, c.Condition = true, true, "" })},
			false, SelectionSelected, ReasonTerminal, []int{1, 0}},
		"one that says nothing does not": {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) { c.Terminal, c.Bare, c.Unexplained, c.Condition = true, true, true, "" })},
			false, SelectionSelected, ReasonExplained, []int{0, 1}},
		"persistent while other work went on": {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) { repeated(c); c.Accompanied = true })},
			false, SelectionAmbiguous, "", []int{0, 1}},
		"persistent past every other": {[]FailureCandidate{plain(1), stood(2, repeated)}, false, SelectionSelected, ReasonPersistent, []int{1, 0}},
		"frequent but not the last":   {[]FailureCandidate{stood(1, repeated), plain(300)}, false, SelectionAmbiguous, "", []int{0, 1}},
		"two that last":               {[]FailureCandidate{stood(1, repeated), stood(2, repeated)}, false, SelectionAmbiguous, "", []int{0, 1}},
		"a repeated warning competes": {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) {
			repeated(c)
			c.Warning, c.Repeated, c.Last = true, true, 0
		})}, false, SelectionAmbiguous, "", []int{0, 1}},
		"a single warning does not": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Warning = true })}, false, SelectionInsufficient, ReasonUnconfirmed, nil},
		"the wrapper of the same failure": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Exception = "a.Cause" }), stood(2, func(c *FailureCandidate) { c.Exception, c.Outer, c.Dependency = "b.Wrapper", "a.Cause", 0 })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"a shared code relates nothing": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Code = "ORA-12514" }), stood(2, func(c *FailureCandidate) { c.Code = "ORA-12514" })},
			false, SelectionAmbiguous, "", []int{0, 1}},
		"unless one only repeats it": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Code = "ORA-12514" }), stood(2, func(c *FailureCandidate) { c.Code, c.Restates, c.Condition, c.Dependency = "ORA-12514", true, "", 0 })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"recovered": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Recovery = RecoveryRecovered })}, false, SelectionQuiet, ReasonAccounted, nil},
		"a later recovery names nothing": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Recovery, c.Open = RecoveryUnknown, false })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"nor does it separate two": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Recovery, c.Open = RecoveryUnknown, false }), plain(2)},
			false, SelectionAmbiguous, "", []int{0, 1}},
		"in a healthy run it does count": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { repeated(c); c.Recovery, c.Open = RecoveryUnknown, false })},
			true, SelectionQuiet, ReasonUnconfirmed, nil},
		"a later recovery names it in part": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Recovery, c.Open, c.Near = RecoveryUnknown, false, true })},
			false, SelectionInsufficient, ReasonUnconfirmed, nil},
		"and it ended the application": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Recovery, c.Open, c.Near, c.Uncaught = RecoveryUnknown, false, true, true })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"contradicted": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Contradicted = true })}, false, SelectionInsufficient, ReasonContradicted, []int{0}},
		"contradicted beside one that stands": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Contradicted = true }), plain(2)},
			false, SelectionSelected, ReasonOnlyCandidate, []int{1}},
		"a drill in a run that is not well": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Disposition = DispositionSimulated })}, false, SelectionInsufficient, ReasonSimulated, []int{0}},
		"a drill in a healthy run":          {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Disposition = DispositionSimulated })}, true, SelectionQuiet, ReasonAccounted, nil},
		"only cleanup":                      {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Phase = PhaseShutdown })}, false, SelectionInsufficient, ReasonStopping, []int{0}},
		"cleanup never competes":            {[]FailureCandidate{plain(1), stood(2, func(c *FailureCandidate) { c.Phase, c.Uncaught = PhaseShutdown, true })}, false, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"healthy, once":                     {[]FailureCandidate{plain(1)}, true, SelectionQuiet, ReasonUnconfirmed, nil},
		"healthy, and it keeps failing":     {[]FailureCandidate{stood(1, repeated)}, true, SelectionSelected, ReasonOnlyCandidate, []int{0}},
		"the newest segment leads when work went on after the other": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { repeated(c); c.Continued = true }), stood(1, func(c *FailureCandidate) { c.Segment = 1 })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{1}},
		"and nothing leads when none did": {[]FailureCandidate{stood(1, repeated), stood(1, func(c *FailureCandidate) { c.Segment, c.Dependency = 1, 99 })},
			false, SelectionAmbiguous, "", []int{0, 1}},
		"what kept it from starting leads over a newer failure": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Terminal = true }), stood(1, func(c *FailureCandidate) { c.Segment, c.Dependency = 1, 99 })},
			false, SelectionSelected, ReasonTerminal, []int{0, 1}},
		"so does what the specification agrees with, whatever followed": {[]FailureCandidate{stood(1, func(c *FailureCandidate) { c.Corroborated, c.Continued = true, true }), stood(1, func(c *FailureCandidate) { c.Segment, c.Dependency = 1, 99 })},
			false, SelectionSelected, ReasonCorroborated, []int{0, 1}},
		"of one failure on both sides the newer is shown": {[]FailureCandidate{stood(1, repeated), stood(1, func(c *FailureCandidate) { c.Segment = 1 })},
			false, SelectionSelected, ReasonOnlyCandidate, []int{1}},
	} {
		t.Run(name, func(t *testing.T) {
			got := SelectFailure(tc.all, tc.healthy)
			if got.Result != tc.result || got.Reason != tc.reason || !slices.Equal(got.Cited, tc.cited) {
				t.Fatalf("%+v, want %s %s %v", got, tc.result, tc.reason, tc.cited)
			}
		})
	}
}

// How often a failure is reported changes nothing by itself, and neither does
// the order in which equal ones are listed: neither leads.
func TestSelectionIgnoresFrequency(t *testing.T) {
	for _, n := range []int{1, 2, 3, 20, 5000} {
		often := stood(1, func(c *FailureCandidate) { c.Count, c.Last = n, 50 })
		later := stood(60, nil)
		for _, all := range [][]FailureCandidate{{often, later}, {later, often}} {
			if got := SelectFailure(all, false); got.Result != SelectionAmbiguous || got.Eligible != 2 {
				t.Errorf("%d reports: %+v", n, got)
			}
		}
	}
	many := make([]FailureCandidate, 40)
	for i := range many {
		many[i] = stood(i, nil)
	}
	if got := SelectFailure(many, false); got.Eligible != 40 || len(got.Cited) != maxCitedFailures {
		t.Errorf("%+v", got)
	}
}

// A selection must cite failures of its own read that the case holds.
func TestCaseSelectionIsValidated(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 80)
	o := reported(read, 1, typeError())
	for name, tc := range map[string]struct {
		s  FailureSelection
		ok bool
	}{
		"cited":           {FailureSelection{Read: read.ID, Result: SelectionSelected, Cited: []string{o.ID}, Eligible: 1}, true},
		"not in the case": {FailureSelection{Read: read.ID, Result: SelectionSelected, Cited: []string{"log1.9"}}, false},
		"of another read": {FailureSelection{Read: "log2", Result: SelectionSelected, Cited: []string{o.ID}}, false},
		"selected none":   {FailureSelection{Read: read.ID, Result: SelectionSelected}, false},
		"ambiguous one":   {FailureSelection{Read: read.ID, Result: SelectionAmbiguous, Cited: []string{o.ID}}, false},
		"quiet":           {FailureSelection{Read: read.ID, Result: SelectionQuiet}, true},
		"no result":       {FailureSelection{Read: read.ID}, false},
	} {
		c := f.newCase(append(f.crashLoop(), o)...)
		c.Selections = []FailureSelection{tc.s}
		_, matched, err := DiagnoseApplicationFailure(c)
		if (err == nil) != tc.ok || tc.ok && matched != (tc.s.Result == SelectionSelected) {
			t.Errorf("%s: matched %v err %v", name, matched, err)
		}
	}
}

// Two reports are one failure only when nothing they name tells them apart.
func TestRelatedFailures(t *testing.T) {
	base := FailureCandidate{Condition: ConditionTimedOut, Dependency: 10, Port: 443, Operation: 5, Scope: 20, Work: 30}
	with := func(edit func(*FailureCandidate)) FailureCandidate {
		c := base
		edit(&c)
		return c
	}
	cause := with(func(c *FailureCandidate) { c.Exception, c.Statement, c.Work = "a.Cause", 40, 0 })
	for name, tc := range map[string]struct {
		a, b FailureCandidate
		want bool
	}{
		"the same operation":      {base, base, true},
		"another peer":            {base, with(func(c *FailureCandidate) { c.Dependency = 11 }), false},
		"another port":            {base, with(func(c *FailureCandidate) { c.Port = 8443 }), false},
		"one names no port":       {base, with(func(c *FailureCandidate) { c.Port = 0 }), true},
		"another instance":        {base, with(func(c *FailureCandidate) { c.Scope = 21 }), false},
		"another object":          {base, with(func(c *FailureCandidate) { c.Work = 31 }), false},
		"refused, then timed out": {base, with(func(c *FailureCandidate) { c.Condition = ConditionRefused }), true},
		"denied, then timed out":  {base, with(func(c *FailureCandidate) { c.Condition = ConditionDenied }), false},
		"cause and wrapper": {cause, with(func(c *FailureCandidate) {
			c.Exception, c.Outer, c.Scope, c.Chain = "b.Wrapper", "a.Cause", 21, []uint32{41, 40}
		}), true},
		"another message of that type": {cause, with(func(c *FailureCandidate) { c.Exception, c.Outer, c.Chain = "b.Wrapper", "a.Cause", []uint32{41, 42} }), true},
		"and nothing else in common": {cause, with(func(c *FailureCandidate) {
			c.Exception, c.Outer, c.Chain, c.Operation = "b.Wrapper", "a.Cause", []uint32{41, 42}, 6
		}), false},
		"a type without a message":    {with(func(c *FailureCandidate) { c.Exception, c.Operation = "a.Cause", 6 }), with(func(c *FailureCandidate) { c.Exception, c.Outer = "b.Wrapper", "a.Cause" }), true},
		"but another condition":       {with(func(c *FailureCandidate) { c.Exception, c.Condition = "a.Cause", ConditionDenied }), with(func(c *FailureCandidate) { c.Exception, c.Outer = "b.Wrapper", "a.Cause" }), false},
		"the wrapper of another peer": {cause, with(func(c *FailureCandidate) { c.Exception, c.Outer, c.Dependency = "b.Wrapper", "a.Cause", 11 }), false},
		"one exception and message":   {cause, with(func(c *FailureCandidate) { c.Exception, c.Statement, c.Dependency, c.Operation = "a.Cause", 40, 0, 0 }), true},
		"in two operations": {with(func(c *FailureCandidate) { c.Exception, c.Statement, c.Dependency = "a.Cause", 40, 0 }),
			with(func(c *FailureCandidate) { c.Exception, c.Statement, c.Dependency, c.Work = "a.Cause", 40, 0, 31 }), false},
		"one code, both explain it": {with(func(c *FailureCandidate) { c.Code, c.Operation = "ORA-1", 6 }), with(func(c *FailureCandidate) { c.Code, c.Operation = "ORA-1", 7 }), false},
	} {
		if got := related(&tc.a, &tc.b); got != tc.want || related(&tc.b, &tc.a) != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// What is selected does not depend on the order of the reports. The one between
// two others says too little to be told from either, and does not join them.
func TestSelectionIgnoresOrder(t *testing.T) {
	of := func(edit func(*FailureCandidate)) FailureCandidate {
		return stood(1, func(c *FailureCandidate) { c.Dependency, c.Operation = 10, 5; edit(c) })
	}
	port := func(n uint16) FailureCandidate { return of(func(c *FailureCandidate) { c.Port = n }) }
	in := func(cond Condition, scope uint32) FailureCandidate {
		return of(func(c *FailureCandidate) { c.Port, c.Condition, c.Scope = 443, cond, scope })
	}
	link := func(typ, outer string, chain ...uint32) FailureCandidate {
		return stood(1, func(c *FailureCandidate) {
			c.Dependency, c.Exception, c.Outer, c.Statement, c.Chain = 0, typ, outer, chain[0], chain
		})
	}
	for name, tc := range map[string]struct {
		all     []FailureCandidate
		stories int
	}{
		"two ports":                         {[]FailureCandidate{port(5432), port(6379)}, 2},
		"two ports and a report without":    {[]FailureCandidate{port(5432), port(0), port(6379)}, 2},
		"two instances":                     {[]FailureCandidate{in(ConditionTimedOut, 20), in(ConditionTimedOut, 21)}, 2},
		"two conditions":                    {[]FailureCandidate{in(ConditionDenied, 0), in(ConditionTimedOut, 0)}, 2},
		"two conditions, one stated thrice": {[]FailureCandidate{in(ConditionDenied, 0), in(ConditionTimedOut, 0), in(ConditionRefused, 0), in(ConditionNone, 0)}, 2},
		"one outage":                        {[]FailureCandidate{in(ConditionRefused, 0), in(ConditionTimedOut, 0), in(ConditionUnavailable, 0)}, 1},
		"one chain":                         {[]FailureCandidate{link("a.Cause", "", 40), link("b.Middle", "a.Cause", 41, 40), link("c.Outer", "b.Middle", 42, 41)}, 1},
		"two chains of one type":            {[]FailureCandidate{link("a.Cause", "", 40), link("b.Wrapper", "a.Cause", 41, 43)}, 2},
	} {
		permute(tc.all, func(all []FailureCandidate) {
			got := SelectFailure(all, false)
			if want := map[bool]SelectionResult{true: SelectionSelected, false: SelectionAmbiguous}[tc.stories == 1]; got.Result != want || len(got.Cited) != tc.stories {
				t.Errorf("%s: %+v of %+v", name, got, all)
			}
		})
	}
}

func permute(all []FailureCandidate, f func([]FailureCandidate)) {
	var place func(int)
	place = func(k int) {
		if k == len(all) {
			f(all)
		}
		for i := k; i < len(all); i++ {
			all[k], all[i] = all[i], all[k]
			place(k + 1)
			all[k], all[i] = all[i], all[k]
		}
	}
	place(0)
}

// Being reported during startup is not evidence that it ended anything, and
// neither is a record that the application worked after.
func TestTerminalNeedsEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		edit   func(*FailureCandidate)
		result SelectionResult
		reason SelectionReason
	}{
		"its record says so":     {func(c *FailureCandidate) { c.Terminal = true }, SelectionSelected, ReasonTerminal},
		"unhandled":              {func(c *FailureCandidate) { c.Uncaught = true }, SelectionSelected, ReasonTerminal},
		"during startup":         {func(c *FailureCandidate) { c.Phase = PhaseStartup }, SelectionAmbiguous, ""},
		"unhandled, and work on": {func(c *FailureCandidate) { c.Uncaught, c.Continued = true, true }, SelectionAmbiguous, ""},
		"the last output":        {func(c *FailureCandidate) { c.Closing = true }, SelectionSelected, ReasonLastOutput},
	} {
		if got := SelectFailure([]FailureCandidate{stood(1, nil), stood(2, tc.edit)}, false); got.Result != tc.result || got.Reason != tc.reason {
			t.Errorf("%s: %+v", name, got)
		}
	}
	o := Observation{Detail: Detail{Failure: FailureDetail{Phase: PhaseStartup}}}
	if candidateOf(o, 0).Terminal {
		t.Error("an observation from startup is terminal")
	}
}

// A liveness failure of an earlier run of the container is not the current
// one's, although its event names only the pod and the container.
func TestLivenessFailureIsOfTheRun(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run := Target{PodUID: "uid-1", Container: "app", Run: Run{ContainerID: "containerd://b"}}
	for name, tc := range map[string]struct {
		started, seen time.Time
		pod           string
		failing       bool
	}{
		"in this run":          {start, start.Add(time.Minute), "uid-1", true},
		"as it started":        {start, start, "uid-1", true},
		"in an earlier run":    {start, start.Add(-time.Second), "uid-1", false},
		"of another pod":       {start, start.Add(time.Minute), "uid-2", false},
		"at an unknown time":   {start, time.Time{}, "uid-1", true},
		"the start is unknown": {time.Time{}, start, "uid-1", true},
	} {
		ready, event := Observation{Code: CodeRunningReady, Target: run}, Observation{Code: CodeLivenessFailed, EvidenceAt: tc.seen}
		ready.Target.Run.StartedAt = tc.started
		event.Target = Target{PodUID: tc.pod, Container: "app"}
		c := Case{Evidence: []Observation{ready, event}}
		if got := c.LivenessFailing(run); got != tc.failing || c.working(run) == tc.failing {
			t.Errorf("%s: failing %v, working %v", name, got, c.working(run))
		}
	}
}
