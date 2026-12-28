package investigation

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// reported is an application failure reported in read, as logsignal
// derives it.
func reported(read LogRead, n int, d Detail) Observation {
	o := obsFailure(read.Target, read.ID, d)
	o.ID, o.CollectedAt = read.ID+"."+itoa(n), at(45)
	return o
}

// entityMissing is a startup failure that names a messaging entity it could
// not find, as the corporate acceptance case reports it.
func entityMissing() Detail {
	return Detail{Exception: "com.example.bus.MessagingEntityNotFoundException", Operation: "initialize_EntityClient",
		Host: "bus.example.test", Count: 2, Failure: FailureDetail{Format: FormatJVM, Kind: KindException,
			Outer: "org.example.context.ApplicationContextException", Chain: 3, Phase: PhaseStartup,
			Condition: ConditionNotFound, Subject: "messaging_entity", Entity: "/orders/subscriptions/order-consumer"}}
}

func typeError() Detail {
	return Detail{Exception: "TypeError", File: "check.py", Line: 3,
		Failure: FailureDetail{Format: FormatPython, Kind: KindException, Uncaught: true, Condition: ConditionNullValue}}
}

func decided(t *testing.T, l Local) (Finding, Recommendation, Recommendation) {
	t.Helper()
	d, r := l.Decision, l.Result
	if d.Finding != r.Findings[0].ID || d.Action < 0 || d.Verify < 0 {
		t.Fatalf("decision %+v for %v", d, findingCodes(r))
	}
	action, verify := r.Recommendations[d.Action], r.Recommendations[d.Verify]
	if !slices.Contains(action.Findings, d.Finding) || action.Kind == ActionVerification || verify.Kind != ActionVerification {
		t.Fatalf("action %+v verify %+v", action, verify)
	}
	return r.Findings[0], action, verify
}

// A specific failure the application reported in the failing run outranks
// how Kubernetes saw the run end, and carries its own check, its impact and
// a recovery check; the relationship stays unverified.
func TestPrioritizeApplicationFailure(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 200)
			startup := f.httpProbe("app", ProbeStartup, "/health", "8080", 30)
			failed := f.probeFailed("app", ProbeStartup, 500, 180, -85)
			c := f.newCase(append(f.crashLoop(), startup, failed, reported(read, 1, entityMissing()))...)
			l := mustLocal(t, requested(c, read))
			primary, action, verify := decided(t, l)
			if primary.Code != FindingApplicationFailure || primary.Strength != StrengthReported {
				t.Fatalf("primary %s (%s): %v", primary.Code, primary.Strength, findingCodes(l.Result))
			}
			if action.Code != ActionReviewReportedFailure || len(action.Findings) != 1 ||
				!strings.HasPrefix(action.Summary, "Compare the messaging entity the application names, bus.example.test/orders/subscriptions/order-consumer,") {
				t.Errorf("action %+v", action)
			}
			if verify.Code != ActionConfirmRecovered ||
				verify.Summary != "Confirm EntityClient initializes successfully, the startup probe passes and the container keeps running without new restarts." {
				t.Errorf("verify %q", verify.Summary)
			}
			var impact []FindingCode
			for _, id := range l.Decision.Impact {
				impact = append(impact, findingByID(l.Result, id).Code)
			}
			if !reflect.DeepEqual(impact, []FindingCode{FindingExitNonZero, FindingStartupFailing, FindingRestartBackoff}) {
				t.Errorf("impact %v", impact)
			}
			for _, claim := range []string{"deleted", "was removed", "create the", "permission", "is misconfigured", "Read the"} {
				if strings.Contains(resultText(l.Result), claim) {
					t.Errorf("result claims %q", claim)
				}
			}
			if rel := l.Relations; len(rel) == 0 || rel[0].Kind != RelationPossible {
				t.Errorf("relations %+v", rel)
			}
		})
	}
}

// Kubernetes causes that alone keep the workload from running stay primary,
// whatever the application also reported.
func TestPrioritizeKubernetesBlockers(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 50)
	oom := f.newCase(f.waiting("app", "CrashLoopBackOff", 4), f.ended("app", RecencyPrevious, "OOMKilled", 137, -90, -80),
		f.spec("app", "registry.example/app:1", ResourceDetail{MemoryLimit: "256Mi", MemoryRequest: "128Mi"}),
		reported(read, 1, typeError()))
	l := mustLocal(t, requested(oom, read))
	primary, action, verify := decided(t, l)
	if primary.Code != FindingOOMKilled || action.Code != ActionReviewMemoryUsage || verify.Code != ActionConfirmNoOOM {
		t.Fatalf("OOMKilled displaced: %v %s %s", findingCodes(l.Result), action.Code, verify.Code)
	}
	if !hasFinding(l.Result, FindingApplicationFailure) || strings.Contains(resultText(l.Result), "limit is too low") {
		t.Errorf("findings %v", findingCodes(l.Result))
	}

	// A claim the lookup did not find is more specific than the pod being
	// unschedulable.
	claim := f.newCase(f.unscheduled(), f.failedScheduling(30), f.claim(CodeClaimNotFound, "data", ""))
	k := mustLocal(t, LocalInput{Case: claim, Logs: LogsNotRequested})
	if got := findingCodes(k.Result); got[0] != FindingClaimNotFound {
		t.Fatalf("claim findings %v", got)
	}
}

// Reported failures that are simulated, logged while stopping, from an
// earlier run or from a container without a failure of its own never
// outrank the Kubernetes symptom; they stay visible, unless a ready container
// reported them once.
func TestPrioritizeAsideFailures(t *testing.T) {
	f := pods()[1]
	simulated := typeError()
	simulated.Failure.Disposition = DispositionSimulated
	stopping := typeError()
	stopping.Failure.Phase = PhaseShutdown
	repeated := typeError() // in a ready container, one report shows nothing lasting
	repeated.Count = 3
	cases := map[string]struct {
		read  LogRead
		extra []Observation
		d     Detail
		found bool
	}{
		"simulated":       {f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 9), nil, simulated, true},
		"while stopping":  {f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 9), nil, stopping, true},
		"earlier run":     {f.logRead("log1", "app", RecencyPrevious, "cid-app-800", 9), nil, typeError(), true},
		"other container": {f.logRead("log1", "sidecar", RecencyCurrent, "cid-sidecar-now", 9), []Observation{f.running("sidecar", true, -300, 0)}, repeated, true},
		"reported once":   {f.logRead("log1", "sidecar", RecencyCurrent, "cid-sidecar-now", 9), []Observation{f.running("sidecar", true, -300, 0)}, typeError(), false},
		"run unconfirmed": {f.logRead("log1", "app", RecencyPrevious, "", 9), nil, typeError(), true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			evidence := append(append(f.crashLoop(), tc.extra...), reported(tc.read, 1, tc.d))
			l := mustLocal(t, requested(f.newCase(evidence...), tc.read))
			if got := l.Result.Findings[0].Code; got != FindingExitNonZero {
				t.Fatalf("primary %s: %v", got, findingCodes(l.Result))
			}
			if hasFinding(l.Result, FindingApplicationFailure) != tc.found {
				t.Fatalf("the reported failure is a finding: %v", !tc.found)
			}
			if slices.ContainsFunc(l.Result.Recommendations, func(a Recommendation) bool { return a.Code == ActionConfirmRecovered }) {
				t.Error("a recovery check for a failure that is not primary")
			}
		})
	}
}

// Without logs the decision is the Kubernetes one: the probe check for the
// probe finding and the probe's own recovery check.
func TestDecisionKubernetesOnly(t *testing.T) {
	f := pods()[0]
	c := f.newCase(f.running("app", false, -300, 0), f.httpProbe("app", ProbeReadiness, "/ready", "8080", 3),
		f.probeFailed("app", ProbeReadiness, 503, 9, 40))
	l := mustLocal(t, LocalInput{Case: c, Logs: LogsNotRequested})
	primary, action, verify := decided(t, l)
	if primary.Code != FindingReadinessFailing || action.Code != ActionCheckProbeHealth || verify.Code != ActionConfirmProbePassing ||
		len(l.Decision.Impact) != 0 {
		t.Fatalf("%s %s %s %v", primary.Code, action.Code, verify.Code, l.Decision.Impact)
	}
	// A probe endpoint that rejects the request names more than an exit code.
	k := mustLocal(t, LocalInput{Case: f.newCase(f.waiting("app", "CrashLoopBackOff", 3), f.ended("app", RecencyPrevious, "Error", 1, -90, -80),
		f.httpProbe("app", ProbeLiveness, "/missing", "8080", 1), f.probeFailed("app", ProbeLiveness, 404, 6, -85)), Logs: LogsNotRequested})
	if got := k.Result.Findings[0].Code; got != FindingLivenessFailing {
		t.Fatalf("primary %s: %v", got, findingCodes(k.Result))
	}
}

// Independent failures stay separate; the primary is chosen the same way
// every time, and no relationship joins two application failures.
func TestPrioritizeMultipleFailures(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 80)
	in := requested(f.newCase(append(f.crashLoop(), tokenRejected(read), reported(read, 2, typeError()))...), read)
	first := mustLocal(t, in)
	if !hasFinding(first.Result, FindingTokenRejected) || !hasFinding(first.Result, FindingApplicationFailure) {
		t.Fatalf("findings %v", findingCodes(first.Result))
	}
	if first.Result.Findings[0].Code != FindingTokenRejected {
		t.Fatalf("primary %v", findingCodes(first.Result))
	}
	for _, rel := range first.Relations {
		k := findingByID(first.Result, rel.Kubernetes)
		if _, ok := FindingFamily(k.Code); !ok {
			t.Errorf("relation joins %s and an application failure", k.Code)
		}
	}
	for range 20 {
		if again := mustLocal(t, in); !reflect.DeepEqual(again, first) {
			t.Fatal("result differs between runs")
		}
	}
}

// Collection order of unrelated containers decides nothing: every order
// yields the same findings, primary, action and recovery check.
func TestPrioritizeOrderIndependent(t *testing.T) {
	f := pods()[1]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 20)
	base := []Observation{f.waiting("app", "CrashLoopBackOff", 5), f.ended("app", RecencyPrevious, "Error", 1, -90, -80),
		f.waiting("worker", "CrashLoopBackOff", 2), f.ended("worker", RecencyPrevious, "Error", 2, -70, -60),
		f.running("proxy", false, -300, 0), f.probeFailed("proxy", ProbeReadiness, 503, 4, 40)}
	for i := range base {
		base[i].ID = "k" + itoa(i)
	}
	summary := func(l Local) string {
		var b strings.Builder
		for _, x := range l.Result.Findings {
			fmt.Fprintf(&b, "%s/%s/%s;", x.ID, x.Code, x.Target.Container)
		}
		r := l.Result.Recommendations
		fmt.Fprintf(&b, "|%s|%s|%v", r[l.Decision.Action].Summary, r[l.Decision.Verify].Summary, l.Decision.Impact)
		return b.String()
	}
	for _, withLog := range []bool{false, true} {
		var want string
		rng := rand.New(rand.NewSource(7))
		for n := range 24 {
			obs := slices.Clone(base)
			if n > 0 {
				rng.Shuffle(len(obs), func(i, j int) { obs[i], obs[j] = obs[j], obs[i] })
			}
			in := LocalInput{Case: f.newCase(obs...), Logs: LogsNotRequested}
			if withLog {
				in = requested(f.newCase(append(obs, reported(read, 1, typeError()))...), read)
			}
			got := summary(mustLocal(t, in))
			if n == 0 {
				want = got
			} else if got != want {
				t.Fatalf("log=%v order %d:\n%s\nwant\n%s", withLog, n, got, want)
			}
		}
		if withLog != strings.Contains(want, "F1/"+string(FindingApplicationFailure)+"/app") {
			t.Errorf("log=%v primary: %s", withLog, want)
		}
	}
}

// The next check follows the reported failure's family and uses its
// structured values; it never asks to read the analyzed log again and
// never proposes a change.
func TestFailureCheckFamilies(t *testing.T) {
	jvm := func(cond Condition, subject string, d Detail) Detail {
		d.Failure.Format, d.Failure.Kind, d.Failure.Condition, d.Failure.Subject = FormatJVM, KindException, cond, subject
		return d
	}
	cases := []struct {
		name string
		d    Detail
		want string
	}{
		{"resource not found", entityMissing(), "Compare the messaging entity the application names, bus.example.test/orders/subscriptions/order-consumer, and its parent scope"},
		{"missing unnamed", jvm(ConditionMissing, "configuration_value", Detail{Exception: "ConfigException", Operation: "load_settings"}),
			"Identify which configuration value the application could not find while loading settings"},
		{"authentication", jvm(ConditionUnauthenticated, "", Detail{Exception: "AuthenticationException", Host: "idp.example.test"}),
			"Identify the credential the application uses for idp.example.test and inspect the identity provider's rejection reason."},
		{"authorization", jvm(ConditionDenied, "", Detail{Exception: "AccessDeniedException", Operation: "read_blob"}),
			"Identify the identity the application uses while reading blob and check which permission the resource denies it."},
		{"connection refused", jvm(ConditionRefused, "", Detail{Exception: "ConnectException", Host: "db.example.test"}),
			"Verify that db.example.test is accepting connections on the host and port the application is configured to use."},
		{"timeout", jvm(ConditionTimedOut, "", Detail{Exception: "SocketTimeoutException", Dependency: "inventory"}),
			"Check whether inventory is reachable from the pod and answers within the application's timeout."},
		{"name resolution", jvm(ConditionNotFound, "", Detail{Exception: "Error", Host: "cache.example.test", Reason: "ENOTFOUND"}),
			"Verify that cache.example.test resolves from the pod"},
		{"invalid value", jvm(ConditionInvalid, "port", Detail{Exception: "NumberFormatException", File: "Config.java", Line: 41}),
			"Find where the port the application reports as invalid at Config.java line 41 is set"},
		{"null value", typeError(), "Inspect how the value used at check.py line 3 is populated, and handle a missing (None) value before that operation."},
		{"unknown exception", Detail{Exception: "LedgerCursorRewoundError", Operation: "resume_LedgerCursor", File: "cursor.js", Line: 141,
			Reason: "ELEDGER_CURSOR_REWOUND", Failure: FailureDetail{Format: FormatNode, Kind: KindException, Uncaught: true}},
			"Inspect the code at cursor.js line 141 while resuming LedgerCursor for the condition that raises LedgerCursorRewoundError (error code ELEDGER_CURSOR_REWOUND)"},
		{"simulated", func() Detail { d := typeError(); d.Failure.Disposition = DispositionSimulated; return d }(),
			"Confirm whether a fault drill or fault injection was running when the application reported TypeError"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failureCheck(Observation{Detail: tc.d})
			if !strings.HasPrefix(got, tc.want) && !strings.Contains(got, tc.want) {
				t.Errorf("check %q\nwant  %q", got, tc.want)
			}
			for _, banned := range []string{"Read the", " log", "rotate", "delete", "Restart", "create the", "increase"} {
				if strings.Contains(got, banned) {
					t.Errorf("check %q contains %q", got, banned)
				}
			}
			if len(got) > maxSummaryLength {
				t.Errorf("check exceeds %d bytes", maxSummaryLength)
			}
		})
	}
}

// Recovery clauses come from structured values only.
func TestRecoveredClause(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 1)
	for _, tc := range []struct {
		o    Observation
		want string
	}{
		{reported(read, 1, entityMissing()), "EntityClient initializes successfully"},
		{reported(read, 1, typeError()), "a new run no longer reports TypeError at check.py line 3"},
		{reported(read, 1, Detail{Operation: "flush_cache"}), "cache flushes successfully"},
		{reported(read, 1, Detail{Operation: "query_registry"}), "registry queries successfully"},
		{tokenRejected(read), "the acquire_token request to mock-identity succeeds"},
		{logged(read, 1, 404, Detail{Operation: "load_catalog", Dependency: "catalog", Method: "GET", Path: "/v1/catalog", Outbound: true}),
			"the GET /v1/catalog request to catalog succeeds"},
	} {
		if got := recoveredClause(tc.o); got != tc.want {
			t.Errorf("clause %q, want %q", got, tc.want)
		}
	}
}

// When the kubelet did kill the run after the startup probe failed, the
// probe restart is impact, not a more specific cause: the application's
// failure stays primary and the probe's own check stays available.
func TestPrioritizeProbeRestart(t *testing.T) {
	f := pods()[0]
	read := f.logRead("log1", "app", RecencyPrevious, "cid-app-910", 200)
	c := f.newCase(append(f.crashLoop(), f.httpProbe("app", ProbeStartup, "/health", "8080", 30),
		f.probeFailed("app", ProbeStartup, 500, 180, -85), f.kill("app", ProbeStartup, -81), reported(read, 1, entityMissing()))...)
	l := mustLocal(t, requested(c, read))
	primary, _, verify := decided(t, l)
	if primary.Code != FindingApplicationFailure || !hasFinding(l.Result, FindingProbeRestart) {
		t.Fatalf("findings %v", findingCodes(l.Result))
	}
	if !slices.ContainsFunc(l.Decision.Impact, func(id string) bool { return findingByID(l.Result, id).Code == FindingProbeRestart }) ||
		!strings.Contains(verify.Summary, "the startup probe passes") {
		t.Errorf("impact %v verify %q", l.Decision.Impact, verify.Summary)
	}
	for _, rel := range l.Relations {
		if rel.Kind == RelationEstablished {
			t.Errorf("relation established: %+v", rel)
		}
	}
}
