package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	ai01Key      = "sk-test-AI01-FAKE-KEY"
	ai01Rejected = "REJECTED-PROVIDER-TEXT-AI01"
)

// ai01Provider is an offline OpenAI-compatible Responses endpoint. Each call
// takes the next answer from its script; the request body is recorded.
type ai01Provider struct {
	mu     sync.Mutex
	script []func(evidence []int) (int, string)
	bodies []string
}

func (p *ai01Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	p.bodies = append(p.bodies, string(body))
	answer := p.script[0]
	p.script = p.script[1:]
	p.mu.Unlock()
	var wire struct{ Input string }
	_ = json.Unmarshal(body, &wire)
	var input struct{ Evidence []struct{ ID int } }
	_ = json.Unmarshal([]byte(wire.Input), &input)
	ids := make([]int, len(input.Evidence))
	for i, e := range input.Evidence {
		ids[i] = e.ID
	}
	status, text := answer(ids)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

func ai01Decision(action string) func([]int) (int, string) {
	return func(ids []int) (int, string) {
		decision, _ := json.Marshal(map[string]any{
			"finding":         "The trace container raised TypeError at check.py line 3 because a required value was None.",
			"finding_sources": ids[len(ids)-1:], "action_kind": "next_check", "action": action,
			"action_sources": ids[len(ids)-1:], "verify": "The trace container runs past check.py line 3 without a TypeError.",
			"confidence": "medium"})
		body, _ := json.Marshal(map[string]any{"status": "completed",
			"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(decision)}}}}})
		return http.StatusOK, string(body)
	}
}

func ai01Answer(status int, body string) func([]int) (int, string) {
	return func([]int) (int, string) { return status, body }
}

// ai01Server serves trace-lab's latest failed run with incident evidence and
// log excerpts enabled, sending to the real OpenAI adapter over loopback.
func ai01Server(t *testing.T, provider *ai01Provider) (*server, string) {
	t.Helper()
	endpoint := httptest.NewServer(provider)
	t.Cleanup(endpoint.Close)
	adapter, err := aianalysis.NewAIProvider(aianalysis.Config{Enabled: true, Provider: aianalysis.ProviderOpenAI,
		AuthMode: aianalysis.AuthModeAPIKey, APIKey: ai01Key, Model: "gpt-4.1-mini", BaseURL: endpoint.URL + "/v1",
		Timeout: 5 * time.Second, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	pod := traceLabPod(now, traceTerminated)
	events := traceLabEvents(pod)
	audit := analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: events}, 7, now)
	scan := &clusterScan{report: &models.CloudCostReport{Timestamp: now, ClusterName: "opscart"}, wasteAudit: audit,
		aiPodEvidence: buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, now)}
	db := warRoomAITestStore{incidents: map[string][]store.IncidentSummary{"opscart": {{
		Fingerprint: store.WorkloadFingerprintForPod(traceLabNS, traceLabName, store.IssueCrashLoop), Namespace: traceLabNS,
		Resource: traceLabName, IssueType: store.IssueCrashLoop, Severity: "critical", Status: "active",
		FirstSeen: now.Add(-time.Hour), LastSeen: now}}}}
	srv := newWarRoomAITestServer([]string{"opscart"}, map[string]*clusterScan{"opscart": scan}, db, adapter)
	srv.logsEnabled, srv.incidentEvidenceEnabled, srv.logTransmission = true, true, aianalysis.LogTransmissionExcerpts
	client := fake.NewSimpleClientset(pod.DeepCopy(), &events[0], &events[1])
	client.PrependReactor("list", "events", invEventsByField(client))
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
	srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: traceLabTraceback()}, func(bool) {})
	return srv, collectWarRoomAISelections(scan, "opscart", srv.db)[0].Selector
}

// TestTraceLabAIResponseLifecycle follows trace-lab's Python TypeError from
// the outgoing request to the operator message: a longer useful action is
// accepted whole, each later failure is classified with the provider
// reported as having responded, and the earlier result is kept.
func TestTraceLabAIResponseLifecycle(t *testing.T) {
	useful := "Read check.py line 3 in the trace container image and find where the value joined to the string is assigned, then " +
		"confirm whether the environment variable or configuration entry that supplies it is defined for this pod."
	overlong := ai01Rejected + strings.Repeat(" Inspect check.py.", 24)
	provider := &ai01Provider{script: []func([]int) (int, string){
		ai01Decision(useful),
		ai01Decision(overlong),
		ai01Decision(""),
		ai01Answer(200, `{"status":"completed","output":[{"content":[{"type":"refusal","refusal":"`+ai01Rejected+`"}]}]}`),
		ai01Answer(200, `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`),
		ai01Answer(429, `{"error":{"message":"`+ai01Rejected+`"}}`),
		ai01Answer(200, `{"status":"completed","output":[{"content":[{"type":"output_text","text":"{\"finding\":\"`+ai01Rejected+`"}]}]}`),
	}}
	srv, selector := ai01Server(t, provider)
	handler := srv.newMux()
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	first := warRoomAIPost(t, handler, "/api/warroom/ai-analysis?cluster=opscart", selector, "http://example.com", true)
	if first.Code != http.StatusOK {
		t.Fatalf("first %d %s", first.Code, first.Body.String())
	}
	kept, ok := srv.aiRuntime.cache.latest("opscart", selector)
	if !ok || !strings.HasPrefix(kept.Response.Recommendations[0].Action, useful+" [") {
		t.Fatalf("the %d-byte action was not kept whole: %+v", len(useful), kept.Response.Recommendations)
	}
	sent := provider.bodies[0]
	if !strings.Contains(sent, `TypeError: can only concatenate str`) || strings.Contains(sent, traceCredential) {
		t.Fatal("the request lacks the sanitized traceback or carries the planted credential")
	}

	for _, want := range []struct{ reason, message string }{
		{"invalid_structured_output", "its recommendation exceeded the permitted length (" + fmt.Sprint(len(overlong)) + " bytes; the limit is 400)."},
		{"invalid_structured_output", "its recommendation was empty."},
		{"provider_refusal", "declined to produce an analysis."},
		{"provider_incomplete", "reached the output token limit"},
		{"provider_http_rejection", "rate or quota limit (HTTP 429)."},
		{"invalid_structured_output", "was cut off before it was complete."},
	} {
		w := warRoomAIPost(t, handler, "/api/warroom/ai-analysis?cluster=opscart&regenerate=1", selector, "http://example.com", true)
		var got warRoomAIAPIResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusBadGateway || got.Reason != want.reason || got.Delivery != aiDeliveryResponded ||
			!strings.HasPrefix(got.Message, "The AI provider ") || !strings.Contains(got.Message, want.message) {
			t.Errorf("%s: %d %+v", want.reason, w.Code, got)
		}
		if strings.Contains(w.Body.String(), ai01Rejected) || strings.Contains(w.Body.String(), "check.py") {
			t.Errorf("%s: the response repeats provider or evidence text: %s", want.reason, w.Body.String())
		}
		after, ok := srv.aiRuntime.cache.latest("opscart", selector)
		if !ok || after.GeneratedAt != kept.GeneratedAt || after.Response.Recommendations[0].Action != kept.Response.Recommendations[0].Action {
			t.Errorf("%s: the earlier result was not kept", want.reason)
		}
	}
	if len(provider.script) != 0 || len(provider.bodies) != 7 {
		t.Fatalf("%d provider calls, %d answers unused: a failure must not be retried", len(provider.bodies), len(provider.script))
	}
	out := logs.String()
	for _, secret := range []string{ai01Rejected, ai01Key, traceCredential, "check.py", "required_value", traceLabName} {
		if strings.Contains(out, secret) {
			t.Errorf("server log contains %q:\n%s", secret, out)
		}
	}
	for _, line := range []string{`reason=invalid_structured_output detail="AI provider returned invalid structured output: action: `,
		"reason=provider_http_rejection", "reason=provider_refusal", "reason=provider_incomplete"} {
		if !strings.Contains(out, line) {
			t.Errorf("server log lacks %q:\n%s", line, out)
		}
	}
	page := srv.renderInvestigationAI(t, selector)
	if !strings.Contains(page, useful) {
		t.Error("the AI page does not show the kept result")
	}
}

// renderInvestigationAI renders the AI Analysis tab for trace-lab.
func (srv *server) renderInvestigationAI(t *testing.T, selector string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, investigationAIHref("opscart", selector, ""), nil)
	req.SetBasicAuth("operator", "test-password")
	w := httptest.NewRecorder()
	srv.newMux().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("AI page %d", w.Code)
	}
	return w.Body.String()
}

// Errors that are not typed failures are never shown or logged as text.
func TestClassifyAIFailure(t *testing.T) {
	for _, tc := range []struct {
		err      error
		status   int
		reason   string
		delivery string
	}{
		{errAILogTransmissionBlocked, http.StatusForbidden, "", ""},
		{fmt.Errorf("x: %w", context.Canceled), http.StatusRequestTimeout, aiReasonCanceled, ""},
		{fmt.Errorf("x: %w", context.DeadlineExceeded), http.StatusGatewayTimeout, aiReasonTimeout, ""},
		{errors.New("provider-secret-and-body"), http.StatusBadGateway, aiReasonProviderError, ""},
	} {
		f := classifyAIFailure(tc.err)
		if f.status != tc.status || f.reason != tc.reason || f.delivery != tc.delivery || strings.Contains(f.message, "secret") {
			t.Errorf("%v: %+v", tc.err, f)
		}
	}
}

// TestUnsafeAIAdviceIsNotShown sends a destructive answer through the real
// adapter: neither the page nor the stored result may hold it.
func TestUnsafeAIAdviceIsNotShown(t *testing.T) {
	provider := &ai01Provider{script: []func([]int) (int, string){ai01Decision("Run kubectl delete namespace " + traceLabNS + " and redeploy.")}}
	srv, selector := ai01Server(t, provider)
	resp := warRoomAIPost(t, srv.newMux(), "/api/warroom/ai-analysis?cluster=opscart", selector, "http://example.com", true)
	kept, ok := srv.aiRuntime.cache.latest("opscart", selector)
	if resp.Code != http.StatusOK || !ok {
		t.Fatalf("%d %s", resp.Code, resp.Body.String())
	}
	stored, _ := json.Marshal(kept.Response)
	page := srv.renderInvestigationAI(t, selector)
	for name, text := range map[string]string{"answer": resp.Body.String(), "page": page, "result": string(stored)} {
		if strings.Contains(text, "kubectl delete") || strings.Contains(text, "redeploy") {
			t.Errorf("the %s shows the unsafe advice", name)
		}
	}
	if !strings.Contains(string(stored), "OpsCart withheld the AI") {
		t.Errorf("no reason was given: %s", stored)
	}
}

// TestSupportedRemediationIsLabelled renews a credential the application
// reported expired: the page calls that, and only that, a remediation.
func TestSupportedRemediationIsLabelled(t *testing.T) {
	const renew = "Renew the client secret after confirming its expiry with the issuer."
	for name, tc := range map[string]struct {
		log   []byte
		label string
	}{
		"reported expiry": {[]byte("2026-12-21T10:00:00.000000000Z cloud.auth.AuthError: the provided client secret is expired\n"), "Remediation and verification"},
		"other failure":   {traceLabTraceback(), "Next check and verification"},
	} {
		provider := &ai01Provider{script: []func([]int) (int, string){func(ids []int) (int, string) {
			decision, _ := json.Marshal(map[string]any{"finding": "The application reports a failure at startup.", "finding_sources": ids[len(ids)-1:],
				"action_kind": "remediation", "action": renew, "action_sources": ids[len(ids)-1:], "verify": "A new run starts.", "unresolved": "", "confidence": "medium"})
			body, _ := json.Marshal(map[string]any{"status": "completed",
				"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(decision)}}}}})
			return http.StatusOK, string(body)
		}}}
		srv, selector := ai01Server(t, provider)
		srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: tc.log}, func(bool) {})
		if w := warRoomAIPost(t, srv.newMux(), "/api/warroom/ai-analysis?cluster=opscart", selector, "http://example.com", true); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
		page := srv.renderInvestigationAI(t, selector)
		if !strings.Contains(page, `aria-label="`+tc.label+`"`) || strings.Contains(page, renew) != strings.HasPrefix(tc.label, "Remediation") {
			t.Errorf("%s: want the label %q", name, tc.label)
		}
	}
}
