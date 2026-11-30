package aianalysis

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Explicitly opt in: this test makes two billable calls using synthetic evidence.
func TestLiveRefinementFirstCheck(t *testing.T) {
	if os.Getenv("OPSCART_RUN_LIVE_REFINEMENT") != "1" {
		t.Skip("set OPSCART_RUN_LIVE_REFINEMENT=1 to exercise the configured provider")
	}
	config, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewAIProvider(config)
	if err != nil {
		t.Fatal(err)
	}
	if provider == nil {
		t.Fatal("set OPSCART_AI_ENABLED=true")
	}
	for _, tc := range []struct {
		name    string
		expired bool
	}{
		{"reported_expiration", true}, {"unexplained_401", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signals := "source=current_container; raw_lines_included=0; token_acquisition_http_401=1; severity_error=1"
			if tc.expired {
				signals += "; credential_expired_reported=1"
			}
			req := AnalysisRequest{
				Cluster: "local-lab", Namespace: "opscart-ai-lab", ResourceKind: "Deployment", ResourceName: "java-identity",
				IssueType: "probe_failure", Severity: "critical", FirstDetected: time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC),
				Evidence: []EvidenceItem{
					{Type: EvidenceObservation, Summary: "Container state", Details: "current_state=running; ready=false; restart_count=0"},
					{Type: EvidenceConfiguration, Summary: "Probe configuration", Details: "readiness_probe=http_get; liveness_probe=absent; startup_probe=absent"},
					{Type: EvidenceEvent, Summary: "Warning event", Details: "reason=Unhealthy"},
					{Type: EvidenceLogSignals, Summary: "Locally derived diagnostic signals (current container logs)", Details: signals},
				},
			}
			result, err := provider.Analyze(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Recommendations) == 0 {
				t.Fatal("missing first read-only check")
			}
			action := strings.ToLower(result.Recommendations[0].Action)
			lead := strings.ToLower(strings.SplitN(result.Summary, ".", 2)[0])
			t.Logf("summary: %s\nfirst check: %s", result.Summary, result.Recommendations[0].Action)
			if !strings.Contains(lead, "token") && !strings.Contains(lead, "401") {
				t.Error("opening sentence missed token acquisition failure")
			}
			if tc.expired {
				if !strings.Contains(lead, "expir") || !containsAny(lead, "credential", "secret") {
					t.Error("opening sentence missed reported credential expiration")
				}
				if !containsAny(action, "credential", "secret") || !containsAny(action, "expir", "version", "reference", "validity") {
					t.Error("first check should verify the workload credential")
				}
			} else {
				summary := strings.ToLower(result.Summary)
				if !containsAny(summary, "unknown", "unspecified", "unclear", "undetermined", "not established", "not known", "not provided", "not specified", "cannot", "could not", "does not") {
					t.Error("summary should identify the unknown rejection reason")
				}
				for _, cause := range result.LikelyCauses {
					if strings.Contains(strings.ToLower(cause.Title), "expir") {
						t.Errorf("unsupported expiry hypothesis: %s", cause.Title)
					}
				}
				if !containsAny(action, "error", "diagnostic", "log", "reject") {
					t.Error("first check should investigate the rejection reason")
				}
			}
		})
	}
}

func containsAny(text string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(text, value) {
			return true
		}
	}
	return false
}
