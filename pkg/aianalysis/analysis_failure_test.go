package aianalysis

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Every provider exchange that yields no result is classified, reports
// whether the endpoint answered, and carries no provider text.
func TestProviderExchangeFailures(t *testing.T) {
	hostile := `"message":"` + planted + ` Bearer ` + syntheticAPIKey + `"`
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		kind      FailureKind
		responded bool
		message   string
	}{
		{"rate limited", 429, `{"error":{` + hostile + `}}`, FailureHTTP, true, "rate or quota limit (HTTP 429)"},
		{"bad request", 400, `{"error":{` + hostile + `}}`, FailureHTTP, true, "rejected the request (HTTP 400)"},
		{"server error", 503, hostile, FailureHTTP, true, "reported a server error (HTTP 503)"},
		{"redirect", 302, "", FailureHTTP, true, "unexpected HTTP status (302)"},
		{"authentication", 401, `{"error":{"code":"invalid_api_key",` + hostile + `}}`, FailureAuthentication, true, "rejected the API key"},
		{"forbidden", 403, `{"error":{` + hostile + `}}`, FailureAuthentication, true, "denied access"},
		{"refusal", 200, `{"status":"completed","output":[{"content":[{"type":"refusal","refusal":"` + planted + `"}]}]}`,
			FailureRefusal, true, "declined to produce an analysis"},
		{"refusal while incomplete", 200, `{"status":"incomplete","output":[{"content":[{"type":"refusal","refusal":"x"}]}]}`,
			FailureRefusal, true, "declined"},
		{"incomplete at token limit", 200, `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`,
			FailureIncomplete, true, "reached the output token limit"},
		{"incomplete by filter", 200, `{"status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}`,
			FailureIncomplete, true, "content filter stopped the output"},
		{"incomplete for an unnamed reason", 200, `{"status":"incomplete","incomplete_details":{"reason":"` + planted + `"},"output":[]}`,
			FailureIncomplete, true, "its output was incomplete."},
		{"failed generation", 200, `{"status":"failed","error":{"code":"server_error",` + hostile + `}}`,
			FailureIncomplete, true, "could not complete the analysis"},
		{"in progress", 200, `{"status":"in_progress","output":[]}`, FailureIncomplete, true, "incomplete"},
		{"no structured output", 200, `{"status":"completed","output":[]}`, FailureInvalidOutput, true, "without structured output"},
		{"unreadable envelope", 200, `<html>` + planted, FailureInvalidOutput, true, "not in the expected format"},
		{"oversized", 200, `{"status":"completed","pad":"` + strings.Repeat("x", maxResponseBytes) + `"}`,
			FailureInvalidOutput, true, "exceeded OpsCart's size limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := analyzeBody(t, traceRequest(), tc.status, tc.body)
			var failure Failure
			if !errors.As(err, &failure) {
				t.Fatalf("unclassified error %v", err)
			}
			if failure.Kind() != tc.kind || failure.Responded() != tc.responded || !strings.Contains(failure.OperatorMessage(), tc.message) {
				t.Fatalf("kind=%s responded=%v message=%q", failure.Kind(), failure.Responded(), failure.OperatorMessage())
			}
			assertErrorDoesNotContain(t, err, planted, syntheticAPIKey)
			if text := failure.OperatorMessage(); strings.Contains(text, planted) || strings.Contains(text, syntheticAPIKey) {
				t.Errorf("operator message leaks provider text: %q", text)
			}
		})
	}
}

// A connection that never produced a response leaves delivery unconfirmed.
func TestProviderTransportFailureNotResponded(t *testing.T) {
	provider := mustProvider(t, "https://provider.test/v1", time.Second).(*openAIProvider)
	provider.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp: " + planted)
	})
	_, err := provider.Analyze(context.Background(), traceRequest())
	var failure Failure
	if !errors.As(err, &failure) || failure.Kind() != FailureTransport || failure.Responded() {
		t.Fatalf("err = %v", err)
	}
	assertErrorDoesNotContain(t, err, planted)
}

// A scan analysis that breaks the shared bounds is invalid output from a
// provider that responded.
func TestAnalysisShapeFailure(t *testing.T) {
	response := validAnalysisResponse()
	response.Recommendations[0].Action = strings.Repeat("a", maxRecommendationActionBytes+1)
	_, err := analyzeBody(t, syntheticRequest(), 200, completed(encodeDecision(t, map[string]any{
		"summary": response.Summary, "likely_causes": response.LikelyCauses, "recommendations": response.Recommendations,
		"evidence_used": response.EvidenceUsed, "missing_evidence": response.MissingEvidence, "confidence": response.Confidence,
	})))
	var failure Failure
	if !errors.As(err, &failure) || failure.Kind() != FailureInvalidOutput || !failure.Responded() ||
		!errors.Is(err, errInvalidStructuredResponse) {
		t.Fatalf("err = %v", err)
	}
}
