package investigation

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Result fixtures reuse t0, at and episode from fixture_test.go. They are
// constructed by hand: they show what the contract can represent and reject,
// not that any rule produces them.

var subject = Target{Cluster: "cluster-a", Namespace: "shop", Workload: "wl-7f3a",
	WorkloadKind: "Deployment", WorkloadName: "checkout", Episode: episode()}

func onPod() Target {
	t := subject
	t.PodUID, t.PodName = "uid-1", "checkout-7d9f-abcde"
	return t
}

// onContainer names a container. With a recency it names one run as well.
func onContainer(name string, recency Recency) Target {
	t := onPod()
	t.Container, t.Recency = name, recency
	switch recency {
	case RecencyCurrent:
		t.Run = Run{ContainerID: "cid-" + name + "-2", StartedAt: at(30)}
	case RecencyPrevious:
		t.Run = Run{ContainerID: "cid-" + name + "-1", StartedAt: at(0)}
	}
	return t
}

func fact(id string, code Code, src Source, s Strength, t Target, d Detail) Observation {
	return Observation{ID: id, Code: code, Source: src, Strength: s, EvidenceAt: at(50),
		CollectedAt: at(55), Target: t, Detail: d}
}

func conclude(id string, code FindingCode, b Basis, s Strength, t Target,
	support ...string) Finding {
	return Finding{ID: id, Code: code, Summary: strings.ReplaceAll(string(code), "_", " "),
		Basis: b, Strength: s, Target: t, Support: support}
}

func advise(kind ActionKind, code ActionCode, t Target, findings []string,
	support ...string) Recommendation {
	return Recommendation{Kind: kind, Code: code,
		Summary: strings.ReplaceAll(string(code), "_", " "), Target: t,
		Findings: findings, Support: support}
}

func newResult(id string, outcome Outcome) Result {
	return Result{ID: id, Target: subject, Generation: 42, CapturedAt: at(45),
		AssessedAt: at(60), Stop: StopComplete, Outcome: outcome}
}

func limit(codes ...GapCode) []Gap {
	var gaps []Gap
	for _, c := range codes {
		gaps = append(gaps, Gap{Code: c})
	}
	return gaps
}

// validResult is a partial diagnosis: a reported token rejection in the
// current run, with the cause unverified and one next check.
func validResult() Result {
	app := onContainer("app", RecencyCurrent)
	r := newResult("inv-1", OutcomePartial)
	r.Evidence = []Observation{
		fact("E1", "container_waiting", SourcePodStatus, StrengthObserved,
			onContainer("app", RecencyUnknown), Detail{Reason: "CrashLoopBackOff"}),
		fact("E2", CodeTokenRejected, SourceContainerLog, StrengthReported, app,
			Detail{Host: "login.example.test"}),
	}
	r.Evidence[1].Status = 401
	f := conclude("F1", "authentication_rejected", BasisDirect, StrengthReported, app, "E2")
	f.Limits = limit(GapCauseUnverified)
	r.Findings = []Finding{f}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, ActionCode(CheckIdentityProvider), app, []string{"F1"}, "E2"),
	}
	return r
}

func TestResultValidates(t *testing.T) {
	r := validResult()
	before := validResult()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r, before) {
		t.Fatal("Validate modified the result")
	}
}

func TestResultRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Result)
		want error
	}{
		{"missing ID", func(r *Result) { r.ID = "" }, ErrInvalidInput},
		{"ID with spaces", func(r *Result) { r.ID = "inv 1" }, ErrInvalidInput},
		{"missing cluster", func(r *Result) { r.Target.Cluster = "" }, ErrInvalidInput},
		{"subject names a run", func(r *Result) {
			r.Target.Run.ContainerID = "cid-app-2"
		}, ErrInvalidInput},
		{"snapshot after assessment", func(r *Result) { r.CapturedAt = at(61) }, ErrInvalidInput},
		{"duplicate evidence ID", func(r *Result) { r.Evidence[1].ID = "E1" }, ErrInvalidInput},
		{"finding ID reuses evidence ID", func(r *Result) {
			r.Findings[0].ID = "E1"
			r.Recommendations[0].Findings = []string{"E1"}
		}, ErrInvalidInput},
		{"evidence from foreign cluster", func(r *Result) {
			r.Evidence[0].Target.Cluster = "cluster-b"
		}, ErrForeignCluster},
		{"evidence without cluster", func(r *Result) {
			r.Evidence[0].Target.Cluster = ""
		}, ErrInvalidInput},
		{"evidence in other namespace", func(r *Result) {
			r.Evidence[0].Target.Namespace = "billing"
		}, ErrInvalidInput},
		{"evidence for another workload", func(r *Result) {
			r.Evidence[0].Target.WorkloadName = "payments"
		}, ErrInvalidInput},
		{"evidence from a prior episode", func(r *Result) {
			r.Evidence[0].Target.Episode = Episode{FirstSeen: at(10)}
		}, ErrInvalidInput},
		{"episode evidence without history", func(r *Result) {
			r.Target.Episode = Episode{}
			for i := range r.Findings {
				r.Findings[i].Target.Episode = Episode{}
			}
			r.Recommendations[0].Target.Episode = Episode{}
			r.Evidence[1].Target.Episode = Episode{}
		}, ErrInvalidInput},
		{"evidence after assessment", func(r *Result) { r.Evidence[0].EvidenceAt = at(61) },
			ErrInvalidInput},
		{"evidence after its collection", func(r *Result) {
			r.Evidence[0].EvidenceAt, r.Evidence[0].CollectedAt = at(56), at(55)
		}, ErrInvalidInput},
		{"unknown source", func(r *Result) { r.Evidence[0].Source = "provider" }, ErrInvalidInput},
		{"unknown strength", func(r *Result) { r.Evidence[0].Strength = "likely" },
			ErrInvalidInput},
		{"malformed code", func(r *Result) { r.Evidence[0].Code = "Container Waiting" },
			ErrInvalidInput},
		{"invalid HTTP status", func(r *Result) { r.Evidence[1].Status = 42 }, ErrInvalidInput},
		{"log line in detail", func(r *Result) {
			r.Evidence[0].Detail.Reason = "ERROR token=abc failed"
		}, ErrInvalidInput},
		{"user in host", func(r *Result) {
			r.Evidence[1].Detail.Host = "user@login.example.test"
		}, ErrInvalidInput},
		{"exit code marked unknown", func(r *Result) { r.Evidence[0].Detail.ExitCode = 1 },
			ErrInvalidInput},
		{"half a resource reference", func(r *Result) {
			r.Evidence[0].Detail.Resource = Ref{Kind: "PersistentVolumeClaim"}
		}, ErrInvalidInput},
		{"finding without support", func(r *Result) { r.Findings[0].Support = nil },
			ErrInvalidInput},
		{"finding cites unknown evidence", func(r *Result) {
			r.Findings[0].Support = []string{"E9"}
		}, ErrInvalidInput},
		{"finding cites evidence twice", func(r *Result) {
			r.Findings[0].Support = []string{"E2", "E2"}
		}, ErrInvalidInput},
		{"finding cites another run", func(r *Result) {
			r.Evidence[1].Target = onContainer("app", RecencyPrevious)
		}, ErrInvalidInput},
		{"finding in foreign cluster", func(r *Result) {
			r.Findings[0].Target.Cluster = "cluster-b"
		}, ErrForeignCluster},
		{"finding observed from reported evidence", func(r *Result) {
			r.Findings[0].Strength = StrengthObserved
		}, ErrInvalidInput},
		{"simulated finding without simulated evidence", func(r *Result) {
			r.Findings[0].Strength = StrengthSimulated
		}, ErrInvalidInput},
		{"unknown basis", func(r *Result) { r.Findings[0].Basis = "assumed" }, ErrInvalidInput},
		{"empty summary", func(r *Result) { r.Findings[0].Summary = " " }, ErrInvalidInput},
		{"multi-line summary", func(r *Result) {
			r.Findings[0].Summary = "token rejected\n\tat com.example.Auth"
		}, ErrInvalidInput},
		{"finding limit cites unknown evidence", func(r *Result) {
			r.Findings[0].Limits = []Gap{{Code: GapCauseUnverified, Support: []string{"E9"}}}
		}, ErrInvalidInput},
		{"recommendation cites nothing", func(r *Result) {
			r.Recommendations[0].Findings, r.Recommendations[0].Support = nil, nil
		}, ErrInvalidInput},
		{"recommendation cites unknown finding", func(r *Result) {
			r.Recommendations[0].Findings = []string{"F9"}
		}, ErrInvalidInput},
		{"recommendation for another container", func(r *Result) {
			r.Recommendations[0].Target = onContainer("proxy", RecencyUnknown)
		}, ErrInvalidInput},
		{"unknown action kind", func(r *Result) { r.Recommendations[0].Kind = "execute" },
			ErrInvalidInput},
		{"remediation without a finding", func(r *Result) {
			r.Recommendations[0].Kind, r.Recommendations[0].Findings = ActionRemediation, nil
		}, ErrInvalidInput},
		{"verification without a finding", func(r *Result) {
			r.Recommendations[0].Kind, r.Recommendations[0].Findings = ActionVerification, nil
		}, ErrInvalidInput},
		{"remediation with insufficient evidence", func(r *Result) {
			r.Outcome = OutcomeInsufficient
			r.Gaps = limit(GapCauseUnverified)
			r.Recommendations[0].Kind = ActionRemediation
		}, ErrInvalidInput},
		{"result gap cites unknown evidence", func(r *Result) {
			r.Gaps = []Gap{{Code: GapLogDenied, Support: []string{"E9"}}}
		}, ErrInvalidInput},
		{"malformed gap code", func(r *Result) { r.Gaps = limit("logs missing") },
			ErrInvalidInput},
		{"unknown outcome", func(r *Result) { r.Outcome = "probable" }, ErrInvalidInput},
		{"unknown stop reason", func(r *Result) { r.Stop = "done" }, ErrInvalidInput},
		{"supported with cause unverified", func(r *Result) { r.Outcome = OutcomeSupported },
			ErrInvalidInput},
		{"supported without findings", func(r *Result) {
			r.Outcome, r.Findings, r.Recommendations = OutcomeSupported, nil, nil
		}, ErrInvalidInput},
		{"supported when interrupted", func(r *Result) {
			r.Outcome, r.Stop, r.Findings[0].Limits = OutcomeSupported, StopDeadline, nil
		}, ErrInvalidInput},
		{"partial without limitation", func(r *Result) { r.Findings[0].Limits = nil },
			ErrInvalidInput},
		{"partial without findings", func(r *Result) {
			r.Findings, r.Recommendations = nil, nil
			r.Gaps = limit(GapCauseUnverified)
		}, ErrInvalidInput},
		{"insufficient without gap", func(r *Result) {
			r.Outcome, r.Findings, r.Recommendations = OutcomeInsufficient, nil, nil
		}, ErrInvalidInput},
		{"too much evidence", func(r *Result) {
			for len(r.Evidence) <= maxEvidence {
				o := r.Evidence[0]
				o.ID = "X" + strconv.Itoa(len(r.Evidence))
				r.Evidence = append(r.Evidence, o)
			}
		}, ErrInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := validResult()
			tc.edit(&r)
			if err := r.Validate(); !errors.Is(err, tc.want) {
				t.Fatalf("Validate() = %v, want %v", err, tc.want)
			}
		})
	}
}

// A finding takes the strength of its weakest premise; claiming less is
// allowed, claiming more is not.
func TestFindingStrength(t *testing.T) {
	obs := func(s ...Strength) []Observation {
		var out []Observation
		for _, x := range s {
			out = append(out, Observation{Strength: x})
		}
		return out
	}
	for _, tc := range []struct {
		claim   Strength
		support []Observation
		ok      bool
	}{
		{StrengthObserved, obs(StrengthObserved, StrengthObserved), true},
		{StrengthObserved, obs(StrengthObserved, StrengthReported), false},
		{StrengthReported, obs(StrengthObserved), true},
		{StrengthCorrelated, obs(StrengthObserved, StrengthCorrelated), true},
		{StrengthReported, obs(StrengthReported, StrengthCorrelated), false},
		{StrengthDocumented, obs(StrengthDocumented), true},
		{StrengthSimulated, obs(StrengthReported, StrengthSimulated), true},
		{StrengthReported, obs(StrengthReported, StrengthSimulated), false},
		{StrengthSimulated, obs(StrengthReported), false},
	} {
		if got := supportedStrength(tc.claim, tc.support); got != tc.ok {
			t.Errorf("supportedStrength(%s, %v) = %v, want %v", tc.claim, tc.support, got, tc.ok)
		}
	}
}

// Validation reports fixed reasons only, never the rejected value.
func TestRejectionHidesInput(t *testing.T) {
	r := validResult()
	r.Evidence[0].Detail.Reason = "password= hunter2"
	err := r.Validate()
	if !errors.Is(err, ErrInvalidInput) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("Validate() = %v", err)
	}
}
