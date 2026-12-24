package aianalysis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// planted is a synthetic secret placed in evidence and in rejected provider
// text. No error or operator message may repeat either.
const planted = "TEST-SENTINEL-AI01"

// traceRequest is an incident request like the trace-lab Python TypeError:
// no route, claim or token evidence, so no local diagnosis replaces the
// provider's text.
func traceRequest() AnalysisRequest {
	return AnalysisRequest{IncidentInvestigation: true, Cluster: "c1", Namespace: "trace-lab", ResourceKind: "Deployment",
		ResourceName: "trace", IssueType: "crash_loop", Severity: "critical", FirstDetected: time.Unix(0, 0).UTC(),
		Evidence: []EvidenceItem{
			{Type: EvidenceObservation, Summary: "Container", Details: "current_state=waiting; reason=CrashLoopBackOff; last_exit_code=1"},
			{Type: EvidenceLogExcerpt, Summary: "Current container log excerpt", Details: "container=trace; run=current\n" +
				"Traceback (most recent call last):\n  File \"/tmp/check.py\", line 3, in <module>\n" +
				"    result = prefix + required_value  # password=[REDACTED]\n" +
				"TypeError: can only concatenate str (not \"NoneType\") to str\n" + planted},
		}}
}

func traceDecision() map[string]any {
	return map[string]any{"finding": "The trace container raised TypeError at check.py line 3 because required_value was None.",
		"finding_sources": []int{2}, "action_kind": "next_check",
		"action": "Read check.py line 3 and find where required_value is set.", "action_sources": []int{2},
		"verify": "The trace container runs without a TypeError.", "confidence": "medium"}
}

func completed(text string) string {
	body, _ := json.Marshal(map[string]any{"status": "completed",
		"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": text}}}}})
	return string(body)
}

// analyzeBody runs one request through the provider against a canned answer.
func analyzeBody(t *testing.T, req AnalysisRequest, status int, body string) (*AnalysisResponse, error) {
	t.Helper()
	provider := mustProvider(t, "https://provider.test/v1", time.Second).(*openAIProvider)
	provider.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	return provider.Analyze(context.Background(), req)
}

func encodeDecision(t *testing.T, d map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// assertFailure checks the classification, that the provider is reported as
// having responded, and that nothing provider-written or planted leaks.
func assertFailure(t *testing.T, err error, kind FailureKind, message string) {
	t.Helper()
	var failure Failure
	if !errors.As(err, &failure) {
		t.Fatalf("unclassified error %v", err)
	}
	if failure.Kind() != kind || !failure.Responded() || !strings.Contains(failure.OperatorMessage(), message) {
		t.Fatalf("kind=%s responded=%v message=%q; want %s with %q", failure.Kind(), failure.Responded(),
			failure.OperatorMessage(), kind, message)
	}
	for _, text := range []string{err.Error(), failure.OperatorMessage()} {
		for _, secret := range []string{planted, "required_value", "check.py", "password", syntheticAPIKey} {
			if strings.Contains(text, secret) {
				t.Errorf("failure text %q contains %q", text, secret)
			}
		}
	}
}

func TestDecisionFieldLimits(t *testing.T) {
	long := "Inspect /tmp/check.py line 3 in the trace container image and identify where required_value is assigned, " +
		"then confirm whether the environment variable or configuration entry that supplies it is defined for the trace-lab Deployment."
	accepted := []struct {
		name, key, value string
	}{
		{"short action", "action", "Read check.py line 3."},
		{"action of the old 220-byte limit plus one", "action", "Check " + strings.Repeat("a", 214) + "."},
		{"meaningful longer troubleshooting check", "action", long},
		{"action at the limit", "action", "Check " + strings.Repeat("a", maxDecisionActionBytes-6)},
		{"multibyte action at the limit", "action", "Check " + strings.Repeat("検", (maxDecisionActionBytes-6)/3)},
		{"finding at the limit", "finding", strings.Repeat("f", maxDecisionFindingBytes)},
		{"verify at the limit", "verify", strings.Repeat("v", maxDecisionVerifyBytes)},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			d := traceDecision()
			d[tc.key] = tc.value
			got, err := analyzeBody(t, traceRequest(), 200, completed(encodeDecision(t, d)))
			if err != nil {
				t.Fatalf("rejected %d bytes: %v", len(tc.value), err)
			}
			// Accepted text is shown whole, never shortened.
			if text := got.Summary + got.Recommendations[0].Action + got.Recommendations[0].Rationale; !strings.Contains(text, tc.value) {
				t.Error("accepted text was altered")
			}
		})
	}
	rejected := []struct {
		name, key string
		value     any
		message   string
	}{
		{"empty action", "action", "", "its recommendation was empty."},
		{"whitespace action", "action", " \t", "its recommendation was empty."},
		{"null action", "action", nil, "its recommendation was missing."},
		{"action wrong type", "action", 42, "its recommendation had the wrong data type."},
		{"action over the limit", "action", planted + strings.Repeat("a", maxDecisionActionBytes),
			"its recommendation exceeded the permitted length (418 bytes; the limit is 400)."},
		{"multibyte action over the limit", "action", strings.Repeat("検", maxDecisionActionBytes/3+1),
			"its recommendation exceeded the permitted length (402 bytes; the limit is 400)."},
		{"finding over the limit", "finding", strings.Repeat("f", maxDecisionFindingBytes+1),
			"its finding exceeded the permitted length (601 bytes; the limit is 600)."},
		{"verify over the limit", "verify", strings.Repeat("v", maxDecisionVerifyBytes+1),
			"its verification step exceeded the permitted length (401 bytes; the limit is 400)."},
		{"no finding citations", "finding_sources", []int{}, "its finding cited no evidence."},
		{"null finding citations", "finding_sources", nil, "its finding cited no evidence."},
		{"citation outside the request", "action_sources", []int{9}, "its recommendation cited evidence that is not part of this request."},
		{"too many citations", "finding_sources", []int{1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1}, "its finding cited more than 10 evidence items."},
		{"citation wrong type", "action_sources", []string{"2"}, "its evidence citations for the recommendation had the wrong data type."},
		{"unknown decision type", "action_kind", "restart", "its decision type was not recognized."},
		{"unknown confidence", "confidence", "certain", "its confidence level was not recognized."},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			d := traceDecision()
			d[tc.key] = tc.value
			_, err := analyzeBody(t, traceRequest(), 200, completed(encodeDecision(t, d)))
			assertFailure(t, err, FailureInvalidOutput, "The AI provider responded, but "+tc.message)
		})
	}
	t.Run("missing action", func(t *testing.T) {
		d := traceDecision()
		delete(d, "action")
		_, err := analyzeBody(t, traceRequest(), 200, completed(encodeDecision(t, d)))
		assertFailure(t, err, FailureInvalidOutput, "its recommendation was missing.")
	})
}

func TestDecisionShapeFailures(t *testing.T) {
	for _, tc := range []struct{ name, text, message string }{
		{"truncated", `{"finding":"The trace container raised TypeError","finding_sources":[2],"action`, "was cut off before it was complete."},
		{"malformed", `{finding: ` + planted + `}`, "was not valid JSON of the expected shape."},
		{"not an object", `"Read check.py"`, "was not valid JSON of the expected shape."},
		{"unknown field", `{"` + planted + `":1}`, "contained a field outside the expected schema."},
		{"trailing data", encodeDecision(t, traceDecision()) + ` {}`, "contained extra data after the result."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := analyzeBody(t, traceRequest(), 200, completed(tc.text))
			assertFailure(t, err, FailureInvalidOutput, tc.message)
		})
	}
}

// OpsCart's own route remediation can exceed a limit when names are long. It
// is still rejected, never shortened, but reported as OpsCart's failure.
func TestDecisionLocalTextFailure(t *testing.T) {
	path := "/" + strings.Repeat("settlement-batches/", 7)
	f := routeFixture{"payments-settlement-reconciliation-worker", "Deployment", "settlement-ledger-gateway",
		"submit_settlement_batch", "POST", path + "v2", path + "v3"}
	_, err := decodeIncidentDecision(goldenRaw(t, routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")),
		f.request(true))
	var failure Failure
	if !errors.As(err, &failure) || failure.Kind() != FailureLocal || !errors.Is(err, errLocalValidation) ||
		!strings.Contains(failure.OperatorMessage(), "the recommendation OpsCart wrote from its local diagnosis exceeded the permitted length") {
		t.Fatalf("err = %v", err)
	}
}

// Unsafe remediation is still replaced by the local route diagnosis: longer
// limits change nothing about which proposals are accepted.
func TestDecisionUnsafeRemediationReplaced(t *testing.T) {
	f := routeFixtures[1]
	unsafe := "Change the readiness probe path from /ready to /healthz and restart the " + f.caller + " pods so the probe passes " +
		"while the dependency is investigated; this keeps traffic flowing to the workload."
	got, err := decodeIncidentDecision(goldenRaw(t, routeDecision("remediation", "The request returned 404.", unsafe, "Probe passes.")),
		f.request(false))
	if err != nil || got.ActionKind != "next_check" || strings.Contains(strings.ToLower(got.Recommendations[0].Action), "probe") {
		t.Fatalf("unsafe proposal kept: %+v %v", got, err)
	}
}

// The schema states every limit decodeIncidentDecision enforces, using only
// keywords the supported providers accept in strict mode.
func TestDecisionSchemaStatesLimits(t *testing.T) {
	schema := incidentDecisionSchema(3)
	properties := schema["properties"].(map[string]any)
	for field, limit := range map[string]string{"finding": "600", "action": "400", "verify": "400",
		"finding_sources": "1 to 10", "action_sources": "1 to 10"} {
		if description := properties[field].(map[string]any)["description"].(string); !strings.Contains(description, limit) {
			t.Errorf("%s description %q does not state %s", field, description, limit)
		}
	}
	raw, _ := json.Marshal([]any{schema, analysisSchema()})
	for _, keyword := range []string{"maxLength", "minLength", "maxItems", "minItems", "pattern"} {
		if strings.Contains(string(raw), `"`+keyword+`"`) {
			t.Errorf("schema uses %s", keyword)
		}
	}
	if !strings.Contains(string(raw), "at most 512 UTF-8 bytes") || !strings.Contains(string(raw), "At most 5 entries.") {
		t.Error("analysis schema does not state its limits")
	}
}
