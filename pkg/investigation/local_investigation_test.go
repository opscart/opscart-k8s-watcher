package investigation

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// logRead is a read of one run of a container of f's pod; log observations
// citing it come from that run.
func (f podFixture) logRead(id, container string, r Recency, containerID string, lines int) LogRead {
	t := f.ctr(container, r)
	t.Run.ContainerID = containerID
	return LogRead{ID: id, Target: t, Outcome: ReadLines, CollectedAt: at(45), Lines: lines, Recognized: 1}
}

// logged is an application request failure reported in read.
func logged(read LogRead, n, status int, d Detail) Observation {
	o := obsRequest(read.Target, status, d)
	o.ID, o.Support, o.CollectedAt = read.ID+"."+itoa(n), []string{read.ID}, at(45)
	return o
}

func tokenRejected(read LogRead) Observation {
	return logged(read, 1, 401, tokenDetail("mock-identity", ExpiryNone))
}

// crashLoop is container app backing off after a previous run, cid-app-910,
// that exited 1.
func (f podFixture) crashLoop() []Observation {
	return []Observation{f.waiting("app", "CrashLoopBackOff", 5), f.ended("app", RecencyPrevious, "Error", 1, -90, -80)}
}

func mustLocal(t *testing.T, in LocalInput) Local {
	t.Helper()
	l, err := DiagnoseLocal(in)
	if err != nil {
		t.Fatal(err)
	}
	if !l.Matched {
		t.Fatal("no diagnosis")
	}
	if err := l.Result.Validate(); err != nil {
		t.Fatalf("invalid result: %v", err)
	}
	return l
}

func requested(c Case, reads ...LogRead) LocalInput {
	return LocalInput{Case: c, Logs: LogsRequested, Reads: reads}
}

func onlyRelation(t *testing.T, l Local) Relation {
	t.Helper()
	if len(l.Relations) != 1 {
		t.Fatalf("relations %+v", l.Relations)
	}
	return l.Relations[0]
}

func findingByID(r Result, id string) Finding {
	i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.ID == id })
	if i < 0 {
		return Finding{}
	}
	return r.Findings[i]
}

// A failure of the run Kubernetes saw end is related to the termination only
// as possible: a finding of its own states that the cause is unverified, and
// the next check is the one that would establish it.
func TestDiagnoseLocalSameRun(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 20)
			l := mustLocal(t, requested(f.newCase(append(f.crashLoop(), tokenRejected(read))...), read))
			rel := onlyRelation(t, l)
			k, a, s := findingByID(l.Result, rel.Kubernetes), findingByID(l.Result, rel.Application), findingByID(l.Result, rel.Statement)
			if rel.Kind != RelationPossible || rel.Gap != GapCauseUnverified || k.Code != FindingExitNonZero ||
				a.Code != FindingTokenRejected || s.Code != FindingSameRun {
				t.Fatalf("relation %+v: %s %s %s", rel, k.Code, a.Code, s.Code)
			}
			if s.Basis != BasisInferred || !hasLimitCode(s, GapCauseUnverified) || strengthRank(s.Strength) > strengthRank(StrengthReported) {
				t.Errorf("statement %+v", s)
			}
			if !strings.Contains(s.Summary, "does not establish that one caused the other") {
				t.Errorf("statement %q", s.Summary)
			}
			relation := recommendationFor(t, l.Result, ActionCheckExitRelation)
			if !reflect.DeepEqual(relation.Findings, []string{k.ID, a.ID, s.ID}) {
				t.Errorf("relationship check %+v", relation)
			}
			if slices.ContainsFunc(l.Result.Recommendations, func(r Recommendation) bool { return r.Code == ActionInspectRunLogs }) {
				t.Error("the inspect-logs check survived a read that answered it")
			}
			// The reported failure is more specific than the exit code: it is
			// primary, and its own check comes first. No strength changes.
			if l.Result.Findings[0].ID != a.ID || a.Strength != StrengthReported || k.Strength != StrengthObserved {
				t.Errorf("priority or strength: %+v", l.Result.Findings)
			}
			dec := l.Decision
			if dec.Finding != a.ID || l.Result.Recommendations[dec.Action].Code != ActionCode(CheckIdentityProvider) ||
				!slices.Contains(dec.Impact, k.ID) || slices.Contains(dec.Impact, s.ID) {
				t.Errorf("decision %+v", dec)
			}
		})
	}
}

// Identity alone relates findings: another container, another run or an
// unconfirmed run is never possible, whatever names, times or statuses say.
func TestDiagnoseLocalIndependent(t *testing.T) {
	f := pods()[0]
	t.Run("other container", func(t *testing.T) {
		read := f.logRead("log1", "sidecar", RecencyCurrent, "cid-sidecar-now", 5)
		l := mustLocal(t, requested(f.newCase(append(f.crashLoop(), f.running("sidecar", true, -300, 0), tokenRejected(read))...), read))
		if rel := onlyRelation(t, l); rel.Kind != RelationIndependent || rel.Gap != GapOtherContainer || rel.Statement != "" {
			t.Fatalf("relation %+v", rel)
		}
		if hasFinding(l.Result, FindingSameRun) {
			t.Fatal("a same-run statement across containers")
		}
	})
	t.Run("earlier run", func(t *testing.T) {
		read := f.logRead("log1", "app", RecencyPrevious, "cid-app-800", 5)
		l := mustLocal(t, requested(f.newCase(append(f.crashLoop(), tokenRejected(read))...), read))
		rel := onlyRelation(t, l)
		a := findingByID(l.Result, rel.Application)
		if rel.Kind != RelationIndependent || rel.Gap != GapPreviousRun || !hasLimitCode(a, GapPreviousRun) {
			t.Fatalf("relation %+v finding %+v", rel, a)
		}
		if hasFinding(l.Result, FindingSameRun) || l.Result.Findings[len(l.Result.Findings)-1].ID != a.ID {
			t.Fatalf("an earlier run's failure is not historical: %v", findingCodes(l.Result))
		}
	})
	t.Run("run unconfirmed", func(t *testing.T) {
		read := f.logRead("log1", "app", RecencyPrevious, "", 5)
		l := mustLocal(t, requested(f.newCase(append(f.crashLoop(), tokenRejected(read))...), read))
		if len(l.Relations) != 0 || hasFinding(l.Result, FindingSameRun) {
			t.Fatalf("relations %+v", l.Relations)
		}
		if a := finding(t, l.Result, FindingTokenRejected); !hasLimitCode(a, GapRunUnconfirmed) {
			t.Fatalf("finding %+v", a)
		}
	})
	t.Run("replaced pod", func(t *testing.T) {
		old := podFixture{s: f.s, uid: "uid-replaced"}
		read := old.logRead("log1", "app", RecencyPrevious, "cid-app-1", 5)
		l := mustLocal(t, requested(f.newCase(append(f.crashLoop(), tokenRejected(read))...), read))
		if a := finding(t, l.Result, FindingTokenRejected); !hasLimitCode(a, GapReplacedPod) || len(l.Relations) != 0 {
			t.Fatalf("finding %+v relations %+v", a, l.Relations)
		}
	})
}

// A readiness failure and a request failure in the running container are
// possibly related; the readiness check replaces the generic probe check.
func TestDiagnoseLocalReadiness(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyCurrent, "cid-app-now", 5)
	l := mustLocal(t, requested(f.newCase(f.running("app", false, -300, 0), f.httpProbe("app", ProbeReadiness, "/ready", "8080", 3),
		f.probeFailed("app", ProbeReadiness, 503, 9, 40), tokenRejected(read)), read))
	if rel := onlyRelation(t, l); rel.Kind != RelationPossible {
		t.Fatalf("relation %+v", rel)
	}
	if next := recommendationFor(t, l.Result, ActionCode(CheckReadinessDep)); !strings.Contains(next.Summary, "/ready") {
		t.Errorf("readiness check %+v", next)
	}
	if primary := l.Result.Findings[0]; primary.Code != FindingTokenRejected ||
		l.Result.Recommendations[l.Decision.Action].Code != ActionCode(CheckIdentityProvider) {
		t.Errorf("primary %s, decision %+v", primary.Code, l.Decision)
	}
	if slices.ContainsFunc(l.Result.Recommendations, func(r Recommendation) bool { return r.Code == ActionCheckProbeHealth }) {
		t.Error("the probe check was not superseded")
	}
}

// A read that produced nothing recognized leaves the Kubernetes check in
// place, says what was examined and keeps the limitation.
func TestDiagnoseLocalUnrecognizedLog(t *testing.T) {
	f := pods()[0]
	for _, partial := range []bool{false, true} {
		read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 40)
		read.Recognized, read.Truncated = 0, partial
		l := mustLocal(t, requested(f.newCase(f.crashLoop()...), read))
		a := action(t, l.Result, ActionNextCheck)
		if a.Code != ActionInspectRunLogs || !strings.HasPrefix(a.Summary, "OpsCart examined") ||
			!slices.ContainsFunc(a.Limits, func(g Gap) bool { return g.Code == GapUnsupported }) {
			t.Fatalf("check %+v", a)
		}
		if got := resultGap(l.Result, GapLogPartial); got != partial || !resultGap(l.Result, GapUnsupported) {
			t.Fatalf("partial=%v gaps %+v", partial, l.Result.Gaps)
		}
		if l.Result.Outcome == OutcomeSupported {
			t.Fatal("an unrecognized log supported the diagnosis")
		}
	}
}

// Reads that were not examined, and disabled logs, are gaps; the Kubernetes
// diagnosis is unchanged by them.
func TestDiagnoseLocalReadGaps(t *testing.T) {
	f := pods()[0]
	base := mustMatch(t, DiagnoseKubernetes, f.newCase(f.crashLoop()...))
	for outcome, want := range map[ReadOutcome]GapCode{ReadDenied: GapLogDenied, ReadTimeout: GapLogTimeout,
		ReadUnavailable: GapLogUnavailable, ReadUnattributed: GapRunUnconfirmed, ReadFailed: GapReadFailed} {
		read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 0)
		read.Outcome = outcome
		l := mustLocal(t, requested(f.newCase(f.crashLoop()...), read))
		if !resultGap(l.Result, want) || !reflect.DeepEqual(findingCodes(l.Result), findingCodes(base)) {
			t.Errorf("%s: gaps %+v findings %v", outcome, l.Result.Gaps, findingCodes(l.Result))
		}
		if action(t, l.Result, ActionNextCheck).Summary != action(t, base, ActionNextCheck).Summary {
			t.Errorf("%s: an unexamined read changed the log check", outcome)
		}
	}
	l := mustLocal(t, LocalInput{Case: f.newCase(f.crashLoop()...), Logs: LogsDisabled})
	if !resultGap(l.Result, GapLogsDisabled) {
		t.Errorf("gaps %+v", l.Result.Gaps)
	}
}

// Without reads the local result is the Kubernetes result: conflicts,
// priorities and limits are kept as DiagnoseKubernetes reports them.
func TestDiagnoseLocalWithoutLogs(t *testing.T) {
	f := pods()[1]
	cases := map[string]Case{
		"oom conflicts with probe kill": f.newCase(f.httpProbe("app", ProbeLiveness, "/live", "8080", 3),
			f.ended("app", RecencyPrevious, "OOMKilled", 137, -100, -80), f.waiting("app", "CrashLoopBackOff", 4),
			f.probeFailed("app", ProbeLiveness, 500, 3, -85), f.kill("app", ProbeLiveness, -84)),
		"priority": f.newCase(f.probeFailed("app", ProbeLiveness, 500, 4, -400), f.httpProbe("app", ProbeLiveness, "/live", "8080", 3),
			f.ended("app", RecencyPrevious, "Error", 1, -100, -90), f.waiting("app", "CrashLoopBackOff", 4712),
			f.running("proxy", false, -300, 0), f.probeFailed("proxy", ProbeReadiness, 503, 9, 40)),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			want := mustMatch(t, DiagnoseKubernetes, c)
			if got := mustLocal(t, LocalInput{Case: c, Logs: LogsNotRequested}); !reflect.DeepEqual(got.Result, want) || len(got.Relations) != 0 {
				t.Fatalf("local result differs:\n%+v\n%+v", got.Result, want)
			}
		})
	}
	if l, err := DiagnoseLocal(LocalInput{Case: f.newCase(f.running("app", true, -300, 0)), Logs: LogsNotRequested}); err != nil || l.Matched {
		t.Fatalf("a healthy pod matched: %+v %v", l, err)
	}
}

// Many log observations stay within the result bounds and every reference
// resolves; repeated runs are identical.
func TestDiagnoseLocalBounds(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 500)
	evidence := f.crashLoop()
	for i := range 50 {
		evidence = append(evidence, logged(read, i+1, 401+i%3, Detail{Operation: "op" + itoa(i), Dependency: "dep" + itoa(i%7)}))
	}
	in := requested(f.newCase(evidence...), read)
	first := mustLocal(t, in)
	if len(first.Result.Findings) > maxFindings || len(first.Result.Recommendations) > maxActions {
		t.Fatalf("%d findings, %d actions", len(first.Result.Findings), len(first.Result.Recommendations))
	}
	for range 20 {
		if again := mustLocal(t, in); !reflect.DeepEqual(again, first) {
			t.Fatal("result differs between runs")
		}
	}
}

func TestDiagnoseLocalRejectsInput(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 5)
	foreign := tokenRejected(read)
	foreign.Target.Cluster = subjects[1].cluster
	if _, err := DiagnoseLocal(requested(f.newCase(append(f.crashLoop(), foreign)...), read)); !errors.Is(err, ErrForeignCluster) {
		t.Fatalf("foreign cluster: %v", err)
	}
	second, third := read, read
	second.ID, third.ID = "log2", "log3"
	negative := read
	negative.Lines = -1
	anonymous := read
	anonymous.Target.PodUID = ""
	for name, in := range map[string]LocalInput{
		"too many reads":      requested(f.newCase(f.crashLoop()...), read, second, third),
		"duplicate read":      requested(f.newCase(f.crashLoop()...), read, read),
		"reads not requested": {Case: f.newCase(f.crashLoop()...), Logs: LogsNotRequested, Reads: []LogRead{read}},
		"unknown access":      {Case: f.newCase(f.crashLoop()...), Logs: "maybe"},
		"negative count":      requested(f.newCase(f.crashLoop()...), negative),
		"pod not identified":  requested(f.newCase(f.crashLoop()...), anonymous),
	} {
		if _, err := DiagnoseLocal(in); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func hasFinding(r Result, code FindingCode) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Code == code })
}

func resultGap(r Result, code GapCode) bool {
	return slices.ContainsFunc(r.Gaps, func(g Gap) bool { return g.Code == code })
}
