package investigation

import (
	"errors"
	"slices"
	"testing"
)

// These scenarios are hand-built contract fixtures. They show that Result can
// represent each case faithfully and that Validate keeps it honest. No rule
// in this package detects any of them yet, and the codes below are
// illustrative; the rules that emit them will own their vocabulary.
const (
	codeWaiting      Code = "container_waiting"
	codeTerminated   Code = "container_terminated"
	codeExpiry       Code = "credential_expiry_reported"
	codeException    Code = "application_exception"
	codeUnscheduled  Code = "pod_unscheduled"
	codeSchedFailed  Code = "failed_scheduling"
	codeClaimMissing Code = "volume_claim_not_found"
	codeRunningReady Code = "container_running_ready"
	codeDNSFailure   Code = "dns_resolution_failed"
	codeTokenOK      Code = "token_acquired"
)

func scenarioAzureExpiry() Result {
	prev := onContainer("app", RecencyPrevious)
	r := newResult("inv-azure", OutcomeSupported)
	r.Evidence = []Observation{
		fact("E1", codeWaiting, SourcePodStatus, StrengthObserved,
			onContainer("app", RecencyUnknown), Detail{Reason: "CrashLoopBackOff"}),
		fact("E2", codeTerminated, SourcePodStatus, StrengthObserved, prev,
			Detail{Reason: "Error", ExitCode: 1, ExitCodeKnown: true}),
		fact("E3", CodeTokenRejected, SourceContainerLog, StrengthReported, prev,
			Detail{Host: "login.microsoftonline.com"}),
		fact("E4", codeExpiry, SourceContainerLog, StrengthReported, prev,
			Detail{Reason: "AADSTS7000222"}),
	}
	r.Evidence[2].Status = 401
	f := conclude("F1", "credential_expiration_reported", BasisDirect, StrengthReported, prev,
		"E3", "E4")
	f.Summary = "The identity provider reported expiration of an application credential."
	f.Limits = limit(GapConfigUnknown) // storage location and owner not established
	fix := advise(ActionRemediation, "renew_expired_credential", prev, []string{"F1"})
	fix.Limits = limit(GapConfigUnknown)
	r.Findings = []Finding{f}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, "locate_credential_source", prev, []string{"F1"}),
		fix,
		advise(ActionVerification, "confirm_token_acquisition", subject, []string{"F1"}),
	}
	return r
}

// oneFact builds a result for one reported or observed fact in the app
// container's current run, with one direct finding limited by gaps.
func oneFact(id string, outcome Outcome, o Observation, code FindingCode,
	next ActionCode, gaps ...GapCode) Result {
	r := newResult(id, outcome)
	o.ID, o.Target = "E1", onContainer("app", RecencyCurrent)
	r.Evidence = []Observation{o}
	f := conclude("F1", code, BasisDirect, o.Strength, o.Target, "E1")
	f.Limits = limit(gaps...)
	r.Findings = []Finding{f}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, next, o.Target, []string{"F1"}, "E1")}
	return r
}

func scenarioUnexplained401() Result {
	o := Observation{Code: CodeTokenRejected, Source: SourceContainerLog,
		Strength: StrengthReported, Status: 401}
	return oneFact("inv-401", OutcomePartial, o, "authentication_rejected",
		ActionCode(CheckIdentityProvider), GapCauseUnverified)
}

func scenarioTypeError() Result {
	o := Observation{Code: codeException, Source: SourceContainerLog,
		Strength: StrengthReported,
		Detail:   Detail{Exception: "TypeError", File: "app/handlers.py", Line: 42}}
	return oneFact("inv-py", OutcomePartial, o, "application_exception",
		"inspect_source_location", GapCauseUnverified)
}

func scenarioSpringProperty() Result {
	o := Observation{Code: "configuration_property_unresolved", Source: SourceContainerLog,
		Strength: StrengthReported, Detail: Detail{
			Exception: "java.lang.IllegalArgumentException", Key: "spring.datasource.url"}}
	r := oneFact("inv-spring", OutcomePartial, o, "configuration_property_missing",
		"check_property_source", GapConfigUnknown)
	r.Gaps = []Gap{{Code: GapConfigUnknown, Support: []string{"E1"}}}
	return r
}

func scenarioMissingPVC() Result {
	claim := Ref{Kind: "PersistentVolumeClaim", Name: "data-checkout"}
	r := newResult("inv-pvc", OutcomeSupported)
	r.Evidence = []Observation{
		fact("E1", codeUnscheduled, SourcePodStatus, StrengthObserved, onPod(),
			Detail{Reason: "Unschedulable"}),
		fact("E2", codeSchedFailed, SourceClusterEvent, StrengthObserved, onPod(),
			Detail{Reason: "FailedScheduling", Resource: claim}),
		fact("E3", codeClaimMissing, SourceResource, StrengthObserved, subject,
			Detail{Resource: claim}),
	}
	r.Findings = []Finding{conclude("F1", "volume_claim_blocks_scheduling", BasisInferred,
		StrengthObserved, onPod(), "E1", "E2", "E3")}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, "compare_claim_name", onPod(), []string{"F1"}, "E3"),
		advise(ActionVerification, "confirm_pod_scheduled", onPod(), []string{"F1"}),
	}
	return r
}

func scenarioOOMKilled() Result {
	prev := onContainer("app", RecencyPrevious)
	r := newResult("inv-oom", OutcomePartial)
	r.Evidence = []Observation{fact("E1", codeTerminated, SourcePodStatus, StrengthObserved,
		prev, Detail{Reason: "OOMKilled", ExitCode: 137, ExitCodeKnown: true})}
	f := conclude("F1", "container_oom_killed", BasisDirect, StrengthObserved, prev, "E1")
	f.Limits = limit(GapCauseUnverified) // no usage evidence: limit vs usage unknown
	r.Findings = []Finding{f}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, "review_memory_usage", prev, []string{"F1"})}
	return r
}

func scenarioProbe404() Result {
	o := Observation{Code: CodeProbeFailed, Source: SourceKubeletEvent,
		Strength: StrengthObserved, Status: 404, Detail: Detail{Path: "/healthz"}}
	return oneFact("inv-probe", OutcomePartial, o, "probe_endpoint_not_found",
		"compare_probe_path", GapConfigUnknown)
}

func scenarioEarlierProbe() Result {
	prev := onContainer("app", RecencyPrevious)
	r := newResult("inv-history", OutcomePartial)
	r.Evidence = []Observation{
		fact("E1", CodeProbeFailed, SourceKubeletEvent, StrengthObserved, prev, Detail{}),
		fact("E2", codeRunningReady, SourcePodStatus, StrengthObserved,
			onContainer("app", RecencyCurrent), Detail{}),
	}
	r.Evidence[0].Status, r.Evidence[0].EvidenceAt = 503, at(20)
	r.Findings = []Finding{conclude("F1", "probe_failed_previous_run", BasisDirect,
		StrengthObserved, prev, "E1")}
	r.Gaps = []Gap{{Code: GapPreviousRun, Support: []string{"E1"}}}
	return r
}

func scenarioCompletedRestarts() Result {
	app := onContainer("app", RecencyUnknown)
	current := onContainer("app", RecencyCurrent)
	current.Run.Restarts, current.Run.RestartsKnown = 6, true
	r := newResult("inv-exit0", OutcomeSupported)
	r.Evidence = []Observation{
		fact("E1", codeTerminated, SourcePodStatus, StrengthObserved,
			onContainer("app", RecencyPrevious), Detail{Reason: "Completed", ExitCodeKnown: true}),
		fact("E2", codeWaiting, SourcePodStatus, StrengthObserved, current,
			Detail{Reason: "CrashLoopBackOff"}),
	}
	r.Findings = []Finding{conclude("F1", "container_exits_successfully", BasisInferred,
		StrengthObserved, app, "E1", "E2")}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, "check_process_lifecycle", app, []string{"F1"})}
	return r
}

func scenarioDNS() Result {
	o := Observation{Code: codeDNSFailure, Source: SourceContainerLog,
		Strength: StrengthReported, Detail: Detail{Exception: "java.net.UnknownHostException",
			Host: "orders-db.shop.svc.cluster.local"}}
	return oneFact("inv-dns", OutcomePartial, o, "dns_resolution_failed",
		"check_service_exists", GapCauseUnverified)
}

func scenarioLogsUnavailable() Result {
	app := onContainer("app", RecencyUnknown)
	r := newResult("inv-nologs", OutcomePartial)
	r.Evidence = []Observation{fact("E1", codeWaiting, SourcePodStatus, StrengthObserved, app,
		Detail{Reason: "CrashLoopBackOff"})}
	r.Findings = []Finding{conclude("F1", "container_crash_looping", BasisDirect,
		StrengthObserved, app, "E1")}
	r.Gaps = limit(GapLogDenied)
	next := advise(ActionNextCheck, "request_log_access", app, nil, "E1")
	next.Limits = limit(GapLogDenied)
	r.Recommendations = []Recommendation{next}
	return r
}

func scenarioBudgetExhausted() Result {
	r := scenarioLogsUnavailable()
	r.ID, r.Gaps, r.Stop = "inv-budget", nil, StopBudget
	r.Recommendations[0].Limits = nil
	return r
}

func scenarioTwoContainers() Result {
	app, proxy := onContainer("app", RecencyCurrent), onContainer("proxy", RecencyCurrent)
	r := newResult("inv-multi", OutcomePartial)
	r.Evidence = []Observation{
		fact("E1", codeException, SourceContainerLog, StrengthReported, app,
			Detail{Exception: "NullPointerException"}),
		fact("E2", "upstream_unavailable", SourceContainerLog, StrengthReported, proxy, Detail{}),
	}
	r.Evidence[1].Status = 503
	f1 := conclude("F1", "application_exception", BasisDirect, StrengthReported, app, "E1")
	f2 := conclude("F2", "upstream_unavailable", BasisDirect, StrengthReported, proxy, "E2")
	f1.Limits, f2.Limits = limit(GapCauseUnverified), limit(GapCauseUnverified)
	r.Findings = []Finding{f1, f2}
	return r
}

func scenarioConflict() Result {
	app := onContainer("app", RecencyCurrent)
	r := newResult("inv-conflict", OutcomeInsufficient)
	r.Evidence = []Observation{
		fact("E1", codeTokenOK, SourceContainerLog, StrengthReported, app, Detail{}),
		fact("E2", CodeTokenRejected, SourceContainerLog, StrengthReported, app, Detail{}),
	}
	r.Evidence[1].Status = 401
	r.Gaps = []Gap{{Code: GapConflict, Support: []string{"E1", "E2"}}}
	r.Recommendations = []Recommendation{
		advise(ActionNextCheck, "compare_token_reports", app, nil, "E1", "E2")}
	return r
}

func TestScenarioContracts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		build   func() Result
		outcome Outcome
		check   func(*testing.T, Result)
	}{
		{"explicit Azure credential expiration", scenarioAzureExpiry, OutcomeSupported,
			func(t *testing.T, r Result) {
				f := r.Findings[0]
				if f.Strength != StrengthReported || !hasLimit(f.Limits, GapConfigUnknown) {
					t.Error("expiry must stay reported, with its source unestablished")
				}
				r.Findings[0].Strength = StrengthObserved
				rejects(t, r, ErrInvalidInput)
			}},
		{"HTTP 401 without explanation", scenarioUnexplained401, OutcomePartial,
			func(t *testing.T, r Result) {
				if slices.ContainsFunc(r.Evidence, func(o Observation) bool {
					return o.Code == CodeExpiryReported
				}) || !hasLimit(r.Findings[0].Limits, GapCauseUnverified) {
					t.Error("a 401 alone is no expiry and leaves the cause unknown")
				}
				r.Outcome = OutcomeSupported
				rejects(t, r, ErrInvalidInput)
			}},
		{"Python TypeError", scenarioTypeError, OutcomePartial, func(t *testing.T, r Result) {
			d := r.Evidence[0].Detail
			if d.Exception != "TypeError" || d.File != "app/handlers.py" || d.Line != 42 {
				t.Errorf("exception and location lost: %+v", d)
			}
			r.Evidence[0].Detail.File = ""
			rejects(t, r, ErrInvalidInput) // a line without a file
		}},
		{"Spring missing property", scenarioSpringProperty, OutcomePartial,
			func(t *testing.T, r Result) {
				if r.Evidence[0].Detail.Key != "spring.datasource.url" ||
					!hasLimit(r.Gaps, GapConfigUnknown) {
					t.Error("missing key or unresolved configuration source lost")
				}
			}},
		{"missing PVC", scenarioMissingPVC, OutcomeSupported, func(t *testing.T, r Result) {
			if r.Findings[0].Basis != BasisInferred || r.Recommendations[0].Kind != ActionNextCheck {
				t.Error("scheduling blocker must be inferred and followed by a next check")
			}
			if slices.ContainsFunc(r.Recommendations, func(a Recommendation) bool {
				return a.Kind == ActionRemediation
			}) {
				t.Error("no remediation is supported for a missing claim")
			}
		}},
		{"OOMKilled", scenarioOOMKilled, OutcomePartial, func(t *testing.T, r Result) {
			d := r.Evidence[0].Detail
			if len(r.Evidence) != 1 || d.Reason != "OOMKilled" || r.Findings[0].Basis != BasisDirect {
				t.Error("only the observed termination may be stated")
			}
		}},
		{"probe HTTP 404", scenarioProbe404, OutcomePartial, func(t *testing.T, r Result) {
			if r.Evidence[0].Status != 404 || !hasLimit(r.Findings[0].Limits, GapConfigUnknown) {
				t.Error("observed 404 must leave the replacement endpoint unknown")
			}
			r.Evidence[0].Detail.Path = "/healthz?token=x"
			rejects(t, r, ErrInvalidInput)
		}},
		{"earlier probe failure", scenarioEarlierProbe, OutcomePartial,
			func(t *testing.T, r Result) {
				if r.Findings[0].Target.Recency != RecencyPrevious {
					t.Error("historical failure attributed to the current run")
				}
				r.Findings[0].Target = onContainer("app", RecencyCurrent)
				rejects(t, r, ErrInvalidInput)
			}},
		{"successful exit with repeated restarts", scenarioCompletedRestarts, OutcomeSupported,
			func(t *testing.T, r Result) {
				d := r.Evidence[0].Detail
				if !d.ExitCodeKnown || d.ExitCode != 0 || d.Exception != "" {
					t.Error("completion must be a known exit 0, not an exception")
				}
			}},
		{"DNS resolution failure", scenarioDNS, OutcomePartial, func(t *testing.T, r Result) {
			if r.Evidence[0].Detail.Host == "" ||
				!hasLimit(r.Findings[0].Limits, GapCauseUnverified) {
				t.Error("host lost or underlying cause claimed")
			}
		}},
		{"logs unavailable", scenarioLogsUnavailable, OutcomePartial,
			func(t *testing.T, r Result) {
				if slices.ContainsFunc(r.Evidence, func(o Observation) bool {
					return o.Source == SourceContainerLog
				}) || !hasLimit(r.Gaps, GapLogDenied) {
					t.Error("unavailable logs must be a gap, not an empty observation")
				}
			}},
		{"budget exhaustion", scenarioBudgetExhausted, OutcomePartial,
			func(t *testing.T, r Result) {
				if len(r.Findings) != 1 {
					t.Error("valid findings dropped on interruption")
				}
				r.Outcome = OutcomeSupported
				rejects(t, r, ErrInvalidInput)
			}},
		{"multiple containers", scenarioTwoContainers, OutcomePartial,
			func(t *testing.T, r Result) {
				r.Findings[0].Support = []string{"E2"}
				rejects(t, r, ErrInvalidInput)
			}},
		{"conflicting evidence", scenarioConflict, OutcomeInsufficient,
			func(t *testing.T, r Result) {
				r.Findings = []Finding{conclude("F1", "authentication_rejected", BasisDirect,
					StrengthReported, onContainer("app", RecencyCurrent), "E2")}
				r.Outcome = OutcomeSupported
				rejects(t, r, ErrInvalidInput)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.build()
			if err := r.Validate(); err != nil {
				t.Fatal(err)
			}
			if r.Outcome != tc.outcome {
				t.Fatalf("outcome = %s, want %s", r.Outcome, tc.outcome)
			}
			tc.check(t, r)
		})
	}
}

// Identical workloads in two clusters stay separate even when every other
// identifier matches.
func TestScenarioClusterIsolation(t *testing.T) {
	a := scenarioMissingPVC()
	b := scenarioMissingPVC()
	for _, tg := range []*Target{&b.Target, &b.Evidence[0].Target, &b.Evidence[1].Target,
		&b.Evidence[2].Target, &b.Findings[0].Target, &b.Recommendations[0].Target,
		&b.Recommendations[1].Target} {
		tg.Cluster = "cluster-b"
	}
	for _, r := range []Result{a, b} {
		if err := r.Validate(); err != nil {
			t.Fatalf("%s: %v", r.Target.Cluster, err)
		}
	}
	a.Evidence[2] = b.Evidence[2]
	rejects(t, a, ErrForeignCluster)
}

func TestScenarioInvalidReferences(t *testing.T) {
	other := scenarioTypeError()
	other.Evidence[0].ID = "E7"
	for name, edit := range map[string]func(*Result){
		"unknown evidence":      func(r *Result) { r.Findings[0].Support = []string{"E9"} },
		"other result evidence": func(r *Result) { r.Findings[0].Support = []string{other.Evidence[0].ID} },
		"unknown finding":       func(r *Result) { r.Recommendations[0].Findings = []string{"F9"} },
		"finding cites finding": func(r *Result) { r.Findings[0].Support = []string{"F1"} },
		"gap cites unknown item": func(r *Result) {
			r.Gaps = []Gap{{Code: GapConfigUnknown, Support: []string{"E9"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := scenarioDNS()
			edit(&r)
			rejects(t, r, ErrInvalidInput)
		})
	}
}

// A local result is built and validated with AI disabled. The package reads
// no setting and calls no provider; TestPackageImports keeps it free of any
// provider, network or Kubernetes dependency.
func TestScenarioAIDisabled(t *testing.T) {
	t.Setenv("OPSCART_AI_ENABLED", "false")
	r := scenarioMissingPVC()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
}

func hasLimit(gaps []Gap, code GapCode) bool {
	return slices.ContainsFunc(gaps, func(g Gap) bool { return g.Code == code })
}

func rejects(t *testing.T, r Result, want error) {
	t.Helper()
	if err := r.Validate(); !errors.Is(err, want) {
		t.Errorf("Validate() = %v, want %v", err, want)
	}
}
