package investigation

import (
	"strings"
	"testing"
)

// TestLocalDiagnosisWithoutAI is the product owner's acceptance entry point.
// It runs the production rules on synthetic structured evidence with AI
// disabled and no provider configured, and logs what each rule concluded:
//
//	OPSCART_AI_ENABLED=false OPSCART_AI_LOG_TRANSMISSION=off \
//	  go test ./pkg/investigation -run '^TestLocalDiagnosisWithoutAI$' -count=1 -v
//
// The package reads no setting, network or cluster (TestPackageImports); the
// environment below only shows that nothing here depends on it.
func TestLocalDiagnosisWithoutAI(t *testing.T) {
	t.Setenv("OPSCART_AI_ENABLED", "false")
	t.Setenv("OPSCART_AI_LOG_TRANSMISSION", "off")
	t.Setenv("OPSCART_AI_API_KEY", "")
	t.Setenv("OPSCART_AI_BASE_URL", "")
	s := subjects[0]
	app := s.container("app", RecencyCurrent)
	customer := customerFailure(s, 404)
	for _, tc := range []struct {
		name string
		rule diagnose
		c    Case
		want Outcome
	}{
		{"Explicit credential expiration", DiagnoseToken, s.newCase(obsRequest(app, 401,
			tokenDetail("mock-identity", ExpiryReported))), OutcomeSupported},
		{"Unexplained token rejection", DiagnoseToken, s.newCase(obsRequest(app, 401,
			tokenDetail("mock-identity", ExpiryNone))), OutcomePartial},
		{"Missing PVC", DiagnoseVolume, s.newCase(obsScheduling(CodeSchedulingFailed, s.scope()),
			obsClaim(CodeClaimNotFound, s.pod(), "app-data", "")), OutcomeSupported},
		{"Unverified outbound route", DiagnoseRoute, s.newCase(customer), OutcomePartial},
		{"Verified route mismatch", DiagnoseRoute, s.newCase(customer,
			obsRoute(s.owner(), "customer-service", "get_customer", "GET", "/customers/v2")),
			OutcomeSupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := mustMatch(t, tc.rule, tc.c)
			if r.Outcome != tc.want {
				t.Fatalf("outcome %s, want %s", r.Outcome, tc.want)
			}
			t.Logf("\n%s", describeResult(tc.name, r, r.Validate()))
		})
	}
}

// describeResult renders a result for a person reading the test output.
func describeResult(name string, r Result, err error) string {
	var b strings.Builder
	line := func(label, text string) { b.WriteString(label + ":\n  " + text + "\n\n") }
	b.WriteString("Scenario: " + name + "\n\n")
	for _, f := range r.Findings {
		line("Finding ("+string(f.Basis)+", "+string(f.Strength)+")", f.Summary)
	}
	labels := map[ActionKind]string{ActionNextCheck: "Next check", ActionRemediation: "Remediation",
		ActionVerification: "Verification"}
	for _, a := range r.Recommendations {
		line(labels[a.Kind], a.Summary)
	}
	var gaps []string
	for _, f := range r.Findings {
		for _, g := range f.Limits {
			gaps = append(gaps, string(g.Code))
		}
	}
	if len(gaps) > 0 {
		line("Evidence gaps", strings.Join(gaps, ", "))
	}
	b.WriteString("Outcome: " + string(r.Outcome) + "\n")
	if err != nil {
		b.WriteString("Result validation: FAIL (" + err.Error() + ")")
	} else {
		b.WriteString("Result validation: PASS")
	}
	return b.String()
}
