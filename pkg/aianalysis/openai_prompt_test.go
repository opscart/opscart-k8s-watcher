package aianalysis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOpenAIPromptPreservesEventAndLogSignalProvenance(t *testing.T) {
	request := syntheticRequest()
	request.Evidence = []EvidenceItem{
		{Type: EvidenceEvent, Summary: "Kubernetes Warning event", Details: "reason=BackOff"},
		{Type: EvidenceLogSignals, Summary: "Locally derived diagnostic signals (previous container logs)", Details: "connection_refused=2"},
	}

	provider := mustProvider(t, "https://provider.test/v1", time.Second).(*openAIProvider)
	provider.client.Transport = roundTripFunc(func(httpRequest *http.Request) (*http.Response, error) {
		var wire openAIRequest
		if err := json.NewDecoder(httpRequest.Body).Decode(&wire); err != nil {
			t.Fatal(err)
		}
		for _, required := range []string{
			"title/summary and type as authoritative provenance boundaries",
			"Kubernetes event evidence",
			"locally derived diagnostic signals from the explicitly labeled current or previous container",
			"Keep these sources explicitly distinct",
			refinementInstructions,
			"Raw logs were never supplied to or analyzed by the AI provider",
			"operator-side review of the relevant container logs or additional locally derived diagnostic signals",
			"never recommend sending raw logs to the AI provider",
			"A startup completion signal is not proof of health, readiness, or sustained availability",
			"Correlate lifecycle signals with structured Kubernetes evidence",
			"preserving their distinct provenance",
		} {
			if !strings.Contains(wire.Instructions, required) {
				t.Errorf("provider prompt missing provenance rule %q", required)
			}
		}
		var supplied AnalysisRequest
		if err := json.Unmarshal([]byte(wire.Input), &supplied); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(supplied.Evidence, request.Evidence) {
			t.Errorf("evidence provenance changed: got %#v", supplied.Evidence)
		}
		encoded, err := json.Marshal(map[string]any{
			"status": "completed",
			"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": validStructuredResponse}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(encoded)))}, nil
	})
	if _, err := provider.Analyze(context.Background(), request); err != nil {
		t.Fatal(err)
	}
}

func TestLogRefinementInstructionsUseReportedSignals(t *testing.T) {
	for _, tc := range []struct{ details, want, absent string }{
		{"severity_error=1; token_acquisition_http_401=2; credential_expired_reported=1", "which version the workload uses", "reason for rejection is unknown"},
		{"token_acquisition_http_401=1; credential_expired_reported=0", "reason for rejection is unknown", "which version the workload uses"},
		{"token_acquisition_http_401=1; severity_error=1", "identity provider's error code", "which version the workload uses"},
		{"severity_error=1; ignored=token_acquisition_http_401=1", refinementInstructions, "separate inbound request"},
	} {
		got := logRefinementInstructions(tc.details)
		if !strings.Contains(got, tc.want) || strings.Contains(got, tc.absent) {
			t.Errorf("unexpected guidance for %q", tc.details)
		}
	}
}

func TestIncidentDecisionProviderBoundary(t *testing.T) {
	req := syntheticRequest()
	req.IncidentInvestigation = true
	req.Evidence = []EvidenceItem{{Type: EvidenceEvent, Summary: "Unhealthy", Details: "probe_http_status=503"}, {Type: EvidenceLogExcerpt, Summary: "Current app", Details: "direction=outbound status=404"}}
	provider := mustProvider(t, "https://provider.test/v1", time.Second).(*openAIProvider)
	decision := map[string]any{"finding": "The outbound call returned 404.", "finding_sources": []int{2}, "action_kind": "next_check", "action": "Verify the expected route.", "action_sources": []int{2}, "verify": "Confirm the request succeeds and the pod becomes Ready.", "confidence": "medium"}
	provider.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var wire openAIRequest
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Fatal(err)
		}
		if wire.Text.Format.Name != "opscart_incident_decision" || !wire.Text.Format.Strict || wire.Instructions != incidentInstructions(req) {
			t.Fatal("incorrect incident contract")
		}
		var sent struct {
			Evidence []struct {
				ID int
				EvidenceItem
			}
		}
		if err := json.Unmarshal([]byte(wire.Input), &sent); err != nil {
			t.Fatal(err)
		}
		if len(sent.Evidence) != len(req.Evidence) {
			t.Fatal("missing numbered evidence")
		}
		for i, e := range sent.Evidence {
			if e.ID != i+1 || e.EvidenceItem != req.Evidence[i] {
				t.Fatalf("wrong evidence mapping at %d", i)
			}
		}
		content, _ := json.Marshal(decision)
		body, _ := json.Marshal(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(content)}}}}})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})
	for _, kind := range []string{"next_check", "remediation"} {
		decision["action_kind"] = kind
		got, err := provider.Analyze(context.Background(), req)
		if err != nil || got.ActionKind != kind || !strings.HasSuffix(got.Summary, "[2]") {
			t.Fatalf("decision=%+v, err=%v", got, err)
		}
	}
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"action_kind", "guess"}, {"finding_sources", []int{3}}, {"action_sources", []int{}}, {"verify", strings.Repeat("x", maxDecisionVerifyBytes+1)},
	} {
		original := decision[tc.key]
		decision[tc.key] = tc.value
		var diagnostic *DecisionValidationError
		if _, err := provider.Analyze(context.Background(), req); !errors.As(err, &diagnostic) || diagnostic.field != tc.key {
			t.Errorf("expected diagnostic for %s; got %v", tc.key, err)
		}
		decision[tc.key] = original
	}
}
