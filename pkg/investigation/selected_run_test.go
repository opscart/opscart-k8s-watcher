package investigation

import (
	"slices"
	"strings"
	"testing"
)

// reportedIn is a refused connection the application logged in read.
func reportedIn(read LogRead) Observation {
	return Observation{ID: read.ID + ".failure1", Code: CodeApplicationFailure, Source: SourceContainerLog,
		Strength: StrengthReported, Support: []string{read.ID}, Target: read.Target, CollectedAt: at(45),
		Detail: Detail{Operation: "open_TideLedger", Host: "ledger.harbour.example", Count: 1,
			Failure: FailureDetail{Kind: KindErrorRecord, Condition: ConditionRefused,
				FailureText: FailureText{Reported: ReportedReason{State: ReasonStated, Text: "cannot open TideLedger: connection refused"}}}}}
}

// The run an operator selects stays the subject after Kubernetes starts the
// next one, whether that one is ready or not. The failure is not carried
// over to the newer run, and nothing says that it caused the restart.
func TestSelectedPastRun(t *testing.T) {
	for _, f := range pods() {
		ended := f.ended("app", RecencyPrevious, "Error", 3, -90, -80)
		read := f.logRead("log1", "app", RecencyPrevious, ended.Target.Run.ContainerID, 12)
		for name, tc := range map[string]struct {
			now    []Observation
			others []FindingCode // Kubernetes findings that must stay visible
		}{
			"then a healthy run": {[]Observation{f.running("app", true, -70, 4)}, nil},
			"then an unready run": {[]Observation{f.running("app", false, -70, 4), f.httpProbe("app", ProbeReadiness, "/tide", "8080", 3),
				f.probeFailed("app", ProbeReadiness, 503, 9, 40)}, []FindingCode{FindingReadinessFailing}},
		} {
			t.Run(f.name()+"/"+name, func(t *testing.T) {
				l := mustLocal(t, requested(f.newCase(append(tc.now, ended, reportedIn(read))...), read))
				primary := l.Result.Findings[0]
				if primary.Code != FindingApplicationFailure || !hasLimitCode(primary, GapPreviousRun) {
					t.Fatalf("findings %v, primary limits %+v", findingCodes(l.Result), primary.Limits)
				}
				if !strings.Contains(primary.Summary, "(previous run)") || primary.Target.Run.ContainerID != ended.Target.Run.ContainerID {
					t.Errorf("the failure is not bound to the run it was read from: %+v", primary)
				}
				for _, g := range primary.Limits {
					if g.Code == GapPreviousRun && !slices.Equal(g.Support, []string{evidenceID(l.Result, tc.now[0].Code)}) {
						t.Errorf("the limit does not cite the newer run's state: %+v", g)
					}
				}
				for _, code := range append(tc.others, FindingExitNonZero) {
					if !hasFinding(l.Result, code) {
						t.Errorf("%s was lost: %v", code, findingCodes(l.Result))
					}
				}
				for _, rel := range l.Relations {
					want := RelationPossible // the exit of the same run
					if findingByID(l.Result, rel.Kubernetes).Code == FindingReadinessFailing {
						want = RelationIndependent // the newer run's state
					}
					if rel.Kind != want {
						t.Errorf("%s is related as %s", findingByID(l.Result, rel.Kubernetes).Code, rel.Kind)
					}
				}
				for _, id := range l.Decision.Impact {
					if findingByID(l.Result, id).Code == FindingReadinessFailing {
						t.Error("the newer run's readiness is shown as an effect of the earlier run's failure")
					}
				}
			})
		}
	}
}

func evidenceID(r Result, code Code) string {
	for _, o := range r.Evidence {
		if o.Code == code {
			return o.ID
		}
	}
	return ""
}

// What does not make a past run the subject.
func TestPastRunStaysHistory(t *testing.T) {
	f := pods()[0]
	ended := f.ended("app", RecencyPrevious, "Error", 3, -90, -80)
	id := ended.Target.Run.ContainerID
	past := func(id string) LogRead { return f.logRead("log1", "app", RecencyPrevious, id, 12) }
	now := f.logRead("log2", "app", RecencyCurrent, "cid-app-now", 12)
	last := func(l Local) Finding { return l.Result.Findings[len(l.Result.Findings)-1] }
	t.Run("a run before the last one", func(t *testing.T) {
		read := past("cid-app-17")
		l := mustLocal(t, requested(f.newCase(f.running("app", false, -70, 4), ended, reportedIn(read)), read))
		if l.Result.Findings[0].Code == FindingApplicationFailure || last(l).Code != FindingApplicationFailure {
			t.Errorf("findings %v", findingCodes(l.Result))
		}
	})
	t.Run("the newer run was read too", func(t *testing.T) {
		read := past(id)
		l := mustLocal(t, requested(f.newCase(f.running("app", false, -70, 4), ended, reportedIn(read), reportedIn(now)), read, now))
		if p := l.Result.Findings[0]; p.Code != FindingApplicationFailure || p.Target.Recency != RecencyCurrent {
			t.Errorf("primary %+v", p)
		}
	})
	t.Run("recovered while another container fails", func(t *testing.T) {
		read := past(id)
		l := mustLocal(t, requested(f.newCase(f.running("app", true, -70, 4), ended, reportedIn(read),
			f.waiting("proxy", "CrashLoopBackOff", 7), f.ended("proxy", RecencyPrevious, "Error", 9, -60, -50)), read))
		if p := l.Result.Findings[0]; p.Target.Container != "proxy" {
			t.Errorf("primary %+v", p)
		}
	})
	t.Run("current run selected after a past failure", func(t *testing.T) {
		l := mustLocal(t, requested(f.newCase(f.running("app", false, -70, 4), ended, reportedIn(now)), now))
		p := l.Result.Findings[0]
		if p.Code != FindingApplicationFailure || hasLimitCode(p, GapPreviousRun) || !strings.Contains(p.Summary, "(current run)") {
			t.Errorf("primary %+v", p)
		}
		if len(l.Relations) != 0 {
			t.Errorf("the past exit is related to the current run: %+v", l.Relations)
		}
	})
}

// How the selected run ended keeps its rank against what its log says:
// OOMKilled still comes first, as it does while the container backs off.
func TestSelectedPastRunOutOfMemory(t *testing.T) {
	f := pods()[0]
	ended := f.ended("app", RecencyPrevious, "OOMKilled", 137, -90, -80)
	read := f.logRead("log1", "app", RecencyPrevious, ended.Target.Run.ContainerID, 12)
	for _, now := range []Observation{f.waiting("app", "CrashLoopBackOff", 4), f.running("app", false, -70, 4), f.running("app", true, -70, 4)} {
		l := mustLocal(t, requested(f.newCase(now, ended, reportedIn(read)), read))
		if p := l.Result.Findings[0]; p.Code != FindingOOMKilled {
			t.Errorf("%s: findings %v", now.Code, findingCodes(l.Result))
		}
	}
}

// A repeated failed operation is a candidate only while no error is read,
// and its summary says what was counted, not what caused it.
func TestRepeatedOperationSummary(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyCurrent, "cid-app-now", 12)
	o := reportedIn(read)
	o.EvidenceAt = at(-60)
	o.Detail.Count = 5
	o.Detail.Failure.Warning = true
	diagnosed := func(o Observation) (Local, error) {
		return DiagnoseLocal(requested(f.newCase(f.running("app", true, -70, 0), o), read))
	}
	if l, err := diagnosed(o); err != nil || l.Matched {
		t.Fatalf("a warning alone is a finding: %v %v", err, findingCodes(l.Result))
	}
	o.Detail.Failure.Repeated, o.Detail.Failure.LastAt = true, at(-20)
	l, err := diagnosed(o)
	if err != nil || !l.Matched {
		t.Fatalf("no finding: %v", err)
	}
	s := l.Result.Findings[0].Summary
	for _, want := range []string{"repeated failure", "5 times in the lines read, from ", "failures outside the lines read are not counted"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q: %s", want, s)
		}
	}
}
