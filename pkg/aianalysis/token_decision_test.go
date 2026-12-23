package aianalysis

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type tokenFixture struct {
	container, run, dependency string
	init                       bool
}

// Evidence IDs: 1 container state, 2 target configuration, 3 log excerpt.
func (f tokenFixture) request(line string) AnalysisRequest {
	config := "container=" + f.container + "; readiness_probe=http_get"
	if f.init {
		config += "; role=init; exit_code=1"
	}
	return AnalysisRequest{
		IncidentInvestigation: true, Cluster: "c1", Namespace: "ns", ResourceKind: "Deployment", ResourceName: "worker",
		IssueType: "probe_failure", Severity: "critical", FirstDetected: time.Unix(0, 0).UTC(),
		Evidence: []EvidenceItem{
			{Type: EvidenceObservation, Summary: "Container", Details: "current_state=running; ready=false"},
			{Type: EvidenceConfiguration, Summary: targetConfigSummary, Details: config},
			{Type: EvidenceLogExcerpt, Summary: "Excerpt", Details: fmt.Sprintf("container=%s; run=%s; observed_restart_count=2\n%s", f.container, f.run, line)},
		},
	}
}

func (f tokenFixture) line(detail string) string {
	line := "operation=acquire_token dependency=" + f.dependency + " status=401"
	if detail != "" {
		line += " " + detail
	}
	return line
}

var tokenFixtures = []tokenFixture{
	{"app", "current", "mock-identity", false},
	{"sync-agent", "previous", "auth-gateway", false},
	{"seed-data", "current", "token-broker", true},
}

// The model's original answer: it invents a bad token, an owning team and a rotation.
func unsupportedTokenDecision() map[string]any {
	return map[string]any{
		"finding": "The service is using an incorrect token.", "finding_sources": []int{3}, "action_kind": "remediation",
		"action":         "Replace the incorrect token with a valid token configured by the identity service team.",
		"action_sources": []int{3}, "verify": "The token is valid and requests return 200.", "confidence": "high",
	}
}

func TestTokenAcquisitionWithoutDetailDisplaysUnknownReasonCheck(t *testing.T) {
	for _, f := range tokenFixtures {
		t.Run(f.container, func(t *testing.T) {
			got := analyzeRouteDecision(t, f.request(f.line("")), unsupportedTokenDecision())
			subject := "Container " + f.container
			verify := fmt.Sprintf("Token acquisition from %s succeeds and the pod becomes Ready.", f.dependency)
			if f.init {
				subject = "Init container " + f.container
				verify = fmt.Sprintf("Token acquisition from %s succeeds, init container %s exits 0, and the app starts.", f.dependency, f.container)
			}
			sources := "[3]"
			if f.init {
				sources = "[3, 2]"
			}
			wantFinding := fmt.Sprintf("%s (%s run) failed acquire_token against %s with HTTP 401, and the rejection reason is unknown. %s", subject, f.run, f.dependency, sources)
			wantAction := fmt.Sprintf("Check the identity provider's diagnostic for this failed acquire_token request to %s to identify the rejection reason. [3]", f.dependency)
			assertDisplayed(t, got, wantFinding, wantAction, verify)
			shown := strings.ToLower(got.Summary + got.Recommendations[0].Action + got.Recommendations[0].Rationale)
			for _, unsupported := range []string{"incorrect", "valid token", "team", "expired", "rotat", "replace"} {
				if strings.Contains(shown, unsupported) {
					t.Errorf("displayed unsupported claim %q", unsupported)
				}
			}
		})
	}
}

func TestReportedClientSecretExpiryDirectsCredentialConfirmation(t *testing.T) {
	for _, f := range tokenFixtures {
		t.Run(f.container, func(t *testing.T) {
			got := analyzeRouteDecision(t, f.request(f.line("detail=invalid_client: client secret expired")), unsupportedTokenDecision())
			step := got.Recommendations[0]
			if got.ActionKind != "next_check" || !strings.Contains(got.Summary, "the application reported that the client secret expired.") ||
				strings.Contains(got.Summary, "unknown") {
				t.Errorf("finding %q", got.Summary)
			}
			wantAction := fmt.Sprintf("Identify the credential the workload actually uses for %s and confirm its expiry or deployed version; rotate it only if that confirms expiry. [3]", f.dependency)
			if step.Action != wantAction {
				t.Errorf("action %q", step.Action)
			}
			if strings.Contains(strings.ToLower(got.Summary+step.Action+step.Rationale), "team") {
				t.Error("ownership claim displayed")
			}
		})
	}
}

func TestOrdinaryApplicationUnauthorizedIsNotReviewed(t *testing.T) {
	f := tokenFixtures[0]
	req := f.request("operation=load_profile dependency=profile-api status=401")
	got := analyzeRouteDecision(t, req, unsupportedTokenDecision())
	if !strings.HasPrefix(got.Summary, "The service is using an incorrect token.") || !strings.HasPrefix(got.Recommendations[0].Action, withheldChange) {
		t.Errorf("reviewed ordinary 401: %+v", got.Recommendations[0])
	}
}
