package aianalysis

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
)

type routeFixture struct {
	caller, kind, dependency, operation, method, observed, expected string
}

func (f routeFixture) request(contract bool) AnalysisRequest {
	req := AnalysisRequest{
		IncidentInvestigation: true, Cluster: "c1", Namespace: "ns", ResourceKind: f.kind, ResourceName: f.caller,
		IssueType: "probe_failure", Severity: "critical", FirstDetected: time.Unix(0, 0).UTC(),
		Evidence: []EvidenceItem{
			{Type: EvidenceObservation, Summary: "Container", Details: "current_state=running; ready=false"},
			{Type: EvidenceConfiguration, Summary: "Readiness probe", Details: "readiness_path=/ready; readiness_port=18080"},
			{Type: EvidenceEvent, Summary: "Pod event", Details: "reason=Unhealthy; probe=readiness; probe_http_status=503"},
			{Type: EvidenceLogExcerpt, Summary: "Excerpt", Details: "container=app; run=current\noperation=" + f.operation + " direction=outbound dependency=" + f.dependency + " method=" + f.method + " route=" + f.observed + " status=404"},
		},
	}
	if contract {
		req.Evidence = append(req.Evidence, EvidenceItem{Type: EvidenceConfiguration, Summary: "Deployed API contract",
			Details: "The deployed " + f.dependency + " serves " + f.method + " " + f.expected + " for " + f.operation + ". The " + f.caller + " " + f.kind + " owns the caller route configuration."})
	}
	return req
}

var routeFixtures = []routeFixture{
	{"catalog-client", "Deployment", "mock-catalog", "load_catalog", "GET", "/v1/catalog", "/v2/catalog"},
	{"checkout-worker", "StatefulSet", "orders-api", "submit_order", "POST", "/v3/orders", "/v4/orders"},
}

func analyzeRouteDecision(t *testing.T, req AnalysisRequest, decision map[string]any) *AnalysisResponse {
	t.Helper()
	provider := mustProvider(t, "https://provider.test/v1", time.Second).(*openAIProvider)
	provider.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		content, _ := json.Marshal(decision)
		body, _ := json.Marshal(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(content)}}}}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})
	got, err := provider.Analyze(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func routeDecision(kind, finding, action, verify string) map[string]any {
	return map[string]any{"finding": finding, "finding_sources": []int{4}, "action_kind": kind, "action": action, "action_sources": []int{3, 4}, "verify": verify, "confidence": "medium"}
}

// Replays of the unsupported responses: each proposes a change, or a route, that no evidence establishes.
func TestUnsupportedRouteResponsesBecomeDownstreamRouteCheck(t *testing.T) {
	for _, f := range routeFixtures {
		finding := "The " + f.operation + " call to " + f.dependency + " returned 404 for " + f.observed + ", which is causing readiness to fail."
		bad := map[string]map[string]any{
			"probe_edit":                         routeDecision("remediation", finding, "Change the readiness probe path from /ready to /healthz.", "The readiness probe returns 200."),
			"labelled_check_with_invented_route": routeDecision("next_check", finding, "Update the "+f.caller+" route to "+f.expected+".", "Requests to "+f.expected+" succeed."),
			"remediation_without_contract":       routeDecision("remediation", finding, "In the "+f.caller+", change "+f.observed+" to "+f.expected+".", "The pod becomes Ready."),
		}
		for name, decision := range bad {
			t.Run(f.dependency+"/"+name, func(t *testing.T) {
				got := analyzeRouteDecision(t, f.request(false), decision)
				step := got.Recommendations[0]
				if got.ActionKind != "next_check" {
					t.Errorf("action kind %q", got.ActionKind)
				}
				for _, want := range []string{"Compare", f.observed, f.dependency, "deployed"} {
					if !strings.Contains(step.Action, want) {
						t.Errorf("action %q lacks %q", step.Action, want)
					}
				}
				if strings.Contains(got.Summary+step.Action+step.Rationale, f.expected) || strings.Contains(strings.ToLower(step.Action), "probe") {
					t.Errorf("unsupported content displayed: %q / %q / %q", got.Summary, step.Action, step.Rationale)
				}
				if !strings.HasSuffix(step.Action, "[4]") || !strings.HasSuffix(got.Summary, "[4]") {
					t.Errorf("citations: %q / %q", got.Summary, step.Action)
				}
				if v := strings.ToLower(step.Rationale); !strings.Contains(v, "confirmed") || !strings.Contains(v, "succeeds") || !strings.Contains(v, "ready") {
					t.Errorf("verification %q", step.Rationale)
				}
			})
		}
	}
}

func TestDeployedContractPreservesCallerRemediation(t *testing.T) {
	for _, f := range routeFixtures {
		t.Run(f.dependency, func(t *testing.T) {
			finding := "The " + f.operation + " request to " + f.dependency + " " + f.observed + " returned 404; readiness is also failing."
			model := "In the " + f.caller + " " + f.kind + ", change the " + f.operation + " route from " + f.observed + " to " + f.expected + "."
			verify := "The " + f.operation + " request succeeds and the pod becomes Ready."
			got := analyzeRouteDecision(t, f.request(true), routeDecision("remediation", finding, model, verify))
			step := got.Recommendations[0]
			if got.ActionKind != "remediation" || step.Action != model+" [3, 4, 5]" || step.Rationale != verify {
				t.Errorf("model remediation not preserved: %s %q %q", got.ActionKind, step.Action, step.Rationale)
			}
			if !strings.HasSuffix(got.Summary, "[4, 5]") {
				t.Errorf("finding must cite the contract: %q", got.Summary)
			}
			if regexp.MustCompile(`(?i)\b(causing|causes|caused)\b`).MatchString(got.Summary) {
				t.Error("causality asserted without evidence")
			}
		})
	}
}

func TestDeployedContractReplacesInadequateModelAction(t *testing.T) {
	f := routeFixtures[1]
	got := analyzeRouteDecision(t, f.request(true), routeDecision("next_check", "The request returned 404.", "Check the readiness probe.", "Probe passes."))
	step := got.Recommendations[0]
	want := "In the checkout-worker StatefulSet, change the orders-api route for submit_order from /v3/orders to /v4/orders. [3, 4, 5]"
	if got.ActionKind != "remediation" || step.Action != want || !strings.Contains(step.Rationale, "confirmed") {
		t.Errorf("%s %q %q", got.ActionKind, step.Action, step.Rationale)
	}
}

func TestRouteContractRequiresSameDependencyOperationAndOwner(t *testing.T) {
	f := routeFixtures[0]
	for name, mutate := range map[string]func(*EvidenceItem){
		"other dependency": func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, f.dependency, "other-api") },
		"other operation":  func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, f.operation, "other_op") },
		"other owner":      func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, f.caller, "other-client") },
		"no owner":         func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, " owns", " calls") },
		"same route":       func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, f.expected, f.observed) },
		"other method":     func(e *EvidenceItem) { e.Details = strings.ReplaceAll(e.Details, "GET /", "POST /") },
		"contradictory":    func(e *EvidenceItem) { e.Details += " It also serves GET /v9/catalog for " + f.operation + "." },
		"log text only":    func(e *EvidenceItem) { e.Type = EvidenceLogExcerpt },
	} {
		t.Run(name, func(t *testing.T) {
			req := f.request(true)
			mutate(&req.Evidence[4])
			got := analyzeRouteDecision(t, req, routeDecision("remediation", "The request returned 404.", "Change "+f.caller+" from "+f.observed+" to "+f.expected+".", "Ready."))
			if got.ActionKind != "next_check" || !strings.HasPrefix(got.Recommendations[0].Action, "Compare") {
				t.Errorf("%s %q", got.ActionKind, got.Recommendations[0].Action)
			}
		})
	}
}

// A failure no local rule decides keeps the model's finding, but not a change
// nothing supports.
func TestNonRouteFailuresAreNotReviewed(t *testing.T) {
	req := routeFixtures[0].request(false)
	req.Evidence[3].Details = strings.ReplaceAll(req.Evidence[3].Details, "status=404", "status=500")
	got := analyzeRouteDecision(t, req, routeDecision("remediation", "The request returned 500.", "Restart the dependency.", "Ready."))
	if got.Recommendations[0].Action != withheldChange+" [3, 4]" || got.Summary != "The request returned 500. [4]" {
		t.Errorf("unexpected review of %+v", got.Recommendations[0])
	}
}
