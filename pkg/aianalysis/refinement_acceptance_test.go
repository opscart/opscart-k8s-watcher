package aianalysis

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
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

// Two optional billable calls with fixed synthetic evidence.
func TestLiveOneClickDownstream404(t *testing.T) {
	if os.Getenv("OPSCART_RUN_LIVE_INVESTIGATION") != "1" {
		t.Skip("set OPSCART_RUN_LIVE_INVESTIGATION=1 to exercise the configured provider")
	}
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewAIProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if provider == nil {
		t.Fatal("set OPSCART_AI_ENABLED=true")
	}
	if live, ok := provider.(*openAIProvider); ok {
		base := live.client.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		live.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := base.RoundTrip(r)
			if err != nil {
				return resp, err
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var wire openAIResponse
			if json.Unmarshal(body, &wire) == nil {
				if text, _ := responseText(wire); text != "" {
					t.Logf("Model proposed: %s", text)
				}
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			return resp, nil
		})
	}
	req := AnalysisRequest{
		IncidentInvestigation: true, Cluster: "local-lab", Namespace: "opscart-ai-lab",
		ResourceKind: "Deployment", ResourceName: "catalog-client", IssueType: "probe_failure", Severity: "critical",
		FirstDetected: time.Date(2026, 11, 29, 20, 0, 0, 0, time.UTC),
		Evidence: []EvidenceItem{
			{Type: EvidenceObservation, Summary: "Container", Details: "current_state=running; ready=false; restart_count=0"},
			{Type: EvidenceConfiguration, Summary: "Readiness probe", Details: "readiness_path=/ready; readiness_port=18080"},
			{Type: EvidenceEvent, Summary: "Pod event", Details: "reason=Unhealthy; probe=readiness; probe_http_status=503"},
			{Type: EvidenceLogExcerpt, Summary: "Selected sanitized container log excerpt", Details: "container=app; run=current\noperation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"},
		},
	}
	for _, tc := range []struct {
		name, kind string
		knownRoute bool
	}{
		{"unverified_route", "next_check", false},
		{"verified_route", "remediation", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := req
			if tc.knownRoute {
				fixture.Evidence = append(append([]EvidenceItem(nil), req.Evidence...), EvidenceItem{Type: EvidenceConfiguration, Summary: "Deployed catalog API contract", Details: "The deployed mock-catalog serves GET /v2/catalog for load_catalog. The catalog-client Deployment owns the caller route configuration."})
			}
			result, err := provider.Analyze(context.Background(), fixture)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Recommendations) != 1 {
				t.Fatal("expected exactly one decision")
			}
			step := result.Recommendations[0]
			t.Logf("OpsCart displayed:\nFinding: %s\n%s: %s\nVerify: %s", result.Summary, result.ActionKind, step.Action, step.Rationale)
			lead := strings.ToLower(strings.SplitN(result.Summary, ".", 2)[0])
			if !strings.Contains(lead, "404") || !strings.Contains(lead, "/v1/catalog") || !strings.Contains(lead, "mock-catalog") {
				t.Error("lead must identify the failing dependency, route and status")
			}
			if !regexp.MustCompile(`\[[0-9, ]*\b4\b[0-9, ]*\]$`).MatchString(result.Summary) {
				t.Error("finding must cite the application excerpt")
			}
			if containsAny(lead, "persistent", "continuous", "repeated", "repeatedly") {
				t.Error("one application request cannot establish frequency")
			}
			if result.ActionKind != tc.kind {
				t.Errorf("action kind=%s, want %s", result.ActionKind, tc.kind)
			}
			action := strings.ToLower(step.Action)
			if containsAny(action, "probe", "/ready") || !containsAny(action, "catalog", "client route", "dependency route") {
				t.Error("action should target the dependency route")
			}
			if tc.knownRoute {
				if !regexp.MustCompile(`(?i)^(?:in [^,]+, )?(update|change|configure|set|replace|modify|switch|correct|point|edit|adjust|patch|deploy|reconfigure)\b`).MatchString(action) {
					t.Error("expected a proposed change to the caller, rather than another inspection")
				}
				for _, field := range []string{result.Summary, step.Action} {
					if !regexp.MustCompile(`\[[0-9, ]*\b5\b[0-9, ]*\]$`).MatchString(field) {
						t.Error("claim about the replacement must cite the supplied deployed specification")
					}
				}
				if !strings.Contains(action, "/v2/catalog") {
					t.Error("remediation missed the verified replacement route")
				}
			} else if regexp.MustCompile(`(?i)\b(causing|causes|caused) (the )?readiness`).MatchString(result.Summary) && !containsAny(strings.ToLower(result.Summary), "likely", "possibly", "may", "might", "could") {
				t.Error("the fixture only establishes correlation between 404 and readiness failure")
			} else if strings.Contains(result.Summary+step.Action+step.Rationale, "/v2/catalog") {
				t.Error("invented a replacement route")
			}
			verify := strings.ToLower(step.Rationale)
			if !containsAny(verify, "ready", "readiness") || !containsAny(verify, "catalog", "dependency", "downstream") {
				t.Error("verify both the operation and workload recovery")
			}
		})
	}
}
