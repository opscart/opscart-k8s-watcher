package investigation

import (
	"errors"
	"strings"
	"testing"
)

func obsFailure(t Target, read string, d Detail) Observation {
	if d.Count == 0 {
		d.Count = 1
	}
	return Observation{Code: CodeApplicationFailure, Source: SourceContainerLog, Strength: StrengthReported,
		Target: t, Support: []string{read}, Detail: d}
}

// A reported startup failure becomes a direct, reported, partial finding
// that restates the structure and asserts nothing about the resource.
func TestDiagnoseApplicationFailureStartup(t *testing.T) {
	for _, s := range subjects {
		t.Run(s.cluster, func(t *testing.T) {
			app := s.container("app", RecencyPrevious)
			r := mustMatch(t, DiagnoseApplicationFailure, s.newCase(obsFailure(app, "log1", Detail{
				Exception: "com.example.queue.QueueNotFoundException", Operation: "initialize_QueueClient",
				Host: "queue.example.test", Count: 2,
				Failure: FailureDetail{Format: FormatJVM, Kind: KindException, Outer: "com.example.boot.StartupException",
					Chain: 2, Phase: PhaseStartup, Condition: ConditionNotFound, Subject: "queue", Entity: "/orders"}})))
			f := r.Findings[0]
			want := "Container app (previous run) reported an application startup failure while initializing QueueClient:" +
				" com.example.queue.QueueNotFoundException, reported inside StartupException." +
				" The application reports that the queue could not be found. The resource it names is queue.example.test/orders." +
				" The same failure was reported 2 times."
			if f.Summary != want || f.Code != FindingApplicationFailure || f.Basis != BasisDirect ||
				f.Strength != StrengthReported || !hasLimit(f.Limits, GapCauseUnverified) || r.Outcome != OutcomePartial {
				t.Errorf("finding %+v outcome %s", f, r.Outcome)
			}
			next := action(t, r, ActionNextCheck)
			if next.Code != ActionReviewReportedFailure || hasAction(r, ActionRemediation) || hasAction(r, ActionVerification) {
				t.Errorf("recommendations %+v", r.Recommendations)
			}
			shown := strings.ToLower(f.Summary + next.Summary)
			for _, claim := range []string{"deleted", "was removed", "misconfigured", "caused", "verified that"} {
				if strings.Contains(shown, claim) {
					t.Errorf("unsupported claim %q", claim)
				}
			}
		})
	}
}

// Each read yields its own finding; reads without a candidate yield none.
func TestDiagnoseApplicationFailurePerRead(t *testing.T) {
	s := subjects[0]
	prev, cur := s.container("app", RecencyPrevious), s.container("app", RecencyCurrent)
	r := mustMatch(t, DiagnoseApplicationFailure, s.newCase(
		obsFailure(prev, "log1", Detail{Exception: "ValueError", File: "run.py", Line: 4,
			Failure: FailureDetail{Format: FormatPython, Kind: KindException, Uncaught: true}}),
		obsFailure(cur, "log2", Detail{Failure: FailureDetail{Kind: KindPanic, Format: FormatGo, Uncaught: true}})))
	if len(r.Findings) != 2 || r.Findings[0].Support[0] != "o1" || r.Findings[1].Support[0] != "o2" {
		t.Fatalf("findings %+v", r.Findings)
	}
	if !strings.Contains(r.Findings[0].Summary, "an unhandled exception: ValueError at run.py line 4") ||
		!strings.Contains(r.Findings[1].Summary, "reported a runtime panic.") {
		t.Errorf("summaries %q / %q", r.Findings[0].Summary, r.Findings[1].Summary)
	}
	mustNotMatch(t, DiagnoseApplicationFailure, s.newCase(obsFailure(cur, "log1",
		Detail{Exception: "com.example.GaugeException", Failure: FailureDetail{Kind: KindException, Warning: true}})))
}

// The failure structure is validated like every other detail token.
func TestFailureDetailValidation(t *testing.T) {
	s := subjects[0]
	app := s.container("app", RecencyCurrent)
	for name, f := range map[string]FailureDetail{
		"format":    {Format: "cobol"},
		"kind":      {Kind: "oops"},
		"phase":     {Phase: "midnight"},
		"condition": {Condition: "angry"},
		"outer":     {Outer: "two words"},
		"subject":   {Subject: "a\nb"},
		"entity":    {Entity: "orders/x"},
		"query":     {Entity: "/orders?sig=x"},
		"chain":     {Chain: -1},
	} {
		_, _, err := DiagnoseApplicationFailure(s.newCase(obsFailure(app, "log1", Detail{Exception: "X", Failure: f})))
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// A reported failure and a Kubernetes mechanism of the same run are related
// as possible in the failure's own words; the request wording is kept for
// requests.
func TestReportedRelationWording(t *testing.T) {
	lo := Observation{Code: CodeApplicationFailure, Target: Target{Recency: RecencyPrevious},
		Detail: Detail{Exception: "a.b.EntityMissingException", Failure: FailureDetail{Phase: PhaseStartup}}}
	finding, check := reportedRelation(lo, "the run's termination", ActionCheckExitRelation, "container relay", "")
	if !strings.Contains(finding, "reported startup failure (EntityMissingException) and the run's termination") ||
		!strings.Contains(finding, "does not establish that one caused the other") ||
		!strings.Contains(check, "exits after it reports the startup failure (EntityMissingException)") {
		t.Errorf("%q / %q", finding, check)
	}
	req := Observation{Code: CodeRequestFailed, Status: 401, Detail: Detail{Operation: "acquire_token", Dependency: "idp"}}
	if finding, _ := requestRelation(req, "the run's termination", ActionCheckExitRelation, "container app", ""); !strings.Contains(finding,
		"failed acquire_token request to idp (HTTP 401)") {
		t.Errorf("%q", finding)
	}
}

// What ranks a failure is what the log shows about it, not its class or its
// position: an uncaught one outranks a logged one, and one the application
// worked on after ranks behind one it did not. Ties keep the earlier report.
func TestRankFailures(t *testing.T) {
	typed := FailureDetail{Kind: KindException}
	plain := FailureDetail{Kind: KindErrorRecord}
	with := func(f FailureDetail, edit func(*FailureDetail)) FailureDetail { edit(&f); return f }
	continued := func(f *FailureDetail) { f.Continued = true }
	uncaught := func(f *FailureDetail) { f.Uncaught = true }
	warning := func(f *FailureDetail) { f.Warning = true }
	recovered := func(f *FailureDetail) { f.Disposition = DispositionRecovered }
	shutdown := func(f *FailureDetail) { f.Phase = PhaseShutdown }
	for name, tc := range map[string]struct {
		in   []FailureDetail
		want int // index of the primary; -1 means none
	}{
		"plain first, class later":         {[]FailureDetail{plain, typed}, 0},
		"class first, plain later":         {[]FailureDetail{typed, plain}, 0},
		"worked on after a class":          {[]FailureDetail{with(typed, continued), plain}, 1},
		"uncaught, whatever the class":     {[]FailureDetail{typed, with(plain, uncaught)}, 1},
		"uncaught even if work was logged": {[]FailureDetail{with(with(typed, uncaught), continued), plain}, 0},
		"cleanup is later but no cause":    {[]FailureDetail{plain, with(typed, shutdown)}, 0},
		"recovered":                        {[]FailureDetail{with(typed, recovered), plain}, 1},
		"only a handled warning":           {[]FailureDetail{with(typed, warning)}, -1},
	} {
		var obs []Observation
		for i, f := range tc.in {
			obs = append(obs, Observation{ID: string(rune('a' + i)), Detail: Detail{Failure: f}})
		}
		r, ok := rankFailures(obs)
		if ok != (tc.want >= 0) || ok && r.primary.ID != obs[tc.want].ID {
			t.Errorf("%s: %v primary %q", name, ok, r.primary.ID)
		}
	}
}
