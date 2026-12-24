package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// invFakeProvider is an OpenAI-compatible Responses endpoint on loopback. It
// records every request body and answers according to mode. Its findings are
// synthetic and never name a corrected profile or value.
type invFakeProvider struct {
	mode  atomic.Value // "", "unsupported", "slow", "hang", "denied", "fail", "invalid", "hostile", "long", "overlong", "refusal", "incomplete"
	calls atomic.Int64
	mu    sync.Mutex
	last  string
}

func (p *invFakeProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/__control" {
		if mode, ok := r.URL.Query()["mode"]; ok {
			p.mode.Store(mode[0])
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"calls": p.calls.Load(), "last": p.last})
		return
	}
	body, _ := io.ReadAll(r.Body)
	p.calls.Add(1)
	p.mu.Lock()
	p.last = string(body)
	p.mu.Unlock()

	mode, _ := p.mode.Load().(string)
	switch mode {
	case "slow":
		time.Sleep(1500 * time.Millisecond)
	case "hang":
		// Longer than the fixture's provider timeout: the request was sent and
		// no answer came back.
		select {
		case <-time.After(invProviderTimeout + time.Second):
		case <-r.Context().Done():
		}
	case "denied":
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"code":"invalid_api_key","message":"Incorrect API key provided: FAKE-PROVIDER-SECRET"}}`)
		return
	case "fail":
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"error":{"message":"upstream stack trace FAKE-INTERNAL-DETAIL"}}`)
		return
	case "refusal":
		fmt.Fprint(w, `{"status":"completed","output":[{"content":[{"type":"refusal","refusal":"FAKE-REFUSAL-TEXT"}]}]}`)
		return
	case "incomplete":
		fmt.Fprint(w, `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`)
		return
	}
	text := invFakeDecision(string(body), mode)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed",
		"output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": text}}}}})
}

// invFakeDecision answers an incident request with a decision citing the
// request's own evidence numbers, and a scan request with an assessment.
func invFakeDecision(body, mode string) string {
	var wire struct {
		Input string `json:"input"`
	}
	_ = json.Unmarshal([]byte(body), &wire)
	var input struct {
		Evidence []struct {
			ID   int    `json:"id"`
			Type string `json:"type"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal([]byte(wire.Input), &input)
	encode := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if len(input.Evidence) == 0 || input.Evidence[0].ID == 0 {
		return encode(map[string]any{
			"summary":          "The app container is restarting after exit code 1. The supplied scan evidence does not identify the application error.",
			"likely_causes":    []any{map[string]any{"title": "A startup error in the application", "rationale": "Exit code 1 with repeated restarts is consistent with a failed start."}},
			"recommendations":  []any{map[string]any{"action": "Inspect the previous container logs for the first application error.", "rationale": "The scan carries no log content."}},
			"evidence_used":    []string{"Observed pod counts", "restart_count=12"},
			"missing_evidence": []string{"The first application error from the failed run."},
			"confidence":       "medium",
		})
	}
	last := len(input.Evidence)
	finding := []int{1, last}
	decision := map[string]any{
		"finding":         "The previous app run ended with the Spring error \"Application run failed\". The supplied evidence does not show which bean or property failed.",
		"finding_sources": finding, "action_kind": "next_check",
		"action":         "Read the previous app run's logs below the failure line for the first Caused by entry.",
		"action_sources": []int{last},
		"verify":         "The app container becomes ready and its restart count stops increasing.",
		"confidence":     "medium",
	}
	switch mode {
	case "unsupported":
		decision["action_kind"] = "remediation"
		decision["action"] = "Correct the failing startup setting through the deployment's approved configuration source."
	case "invalid":
		decision["finding_sources"] = []int{last + 40}
	case "long":
		decision["action"] = invLongAction
	case "overlong":
		decision["action"] = "FAKE-OVERLONG-TEXT " + strings.Repeat("Read the previous app run's logs below the failure line. ", 8)
	case "hostile":
		// Mostly supported text, so that the page and not the review is tested.
		decision["finding"] = "The previous app run failed with exit code 1, container app is waiting in CrashLoopBackOff, and its restart count and previous logs show restarts. <script>__aiXss=1</script><img src=x onerror=__aiXss=2> " + strings.Repeat("unbroken-identifier-", 12)
	}
	return encode(decision)
}

// invLongAction is a useful check longer than the earlier 220-byte limit.
const invLongAction = "Read the previous app run's logs below the \"Application run failed\" line for the first Caused by entry, " +
	"and note the bean, property or configuration source it names before comparing it with the deployed application configuration."

// invProviderTimeout bounds each fixture provider call.
const invProviderTimeout = 3 * time.Second

// invAIServer is one dashboard configuration served for the AI browser checks.
type invAIServer struct {
	name               string
	ai, incident, logs bool
	transmission       aianalysis.LogTransmission
	url                string
	srv                *server
	original           *clusterScan
}

// investigationAIBrowserFixture serves the Evidence fixture's clusters under
// several AI policies, all sending to one fake provider.
func investigationAIBrowserFixture(t *testing.T, provider string) []*invAIServer {
	t.Helper()
	configs := []*invAIServer{
		{name: "excerpts", ai: true, incident: true, logs: true, transmission: aianalysis.LogTransmissionExcerpts},
		{name: "off", ai: true, incident: true, logs: true, transmission: aianalysis.LogTransmissionOff},
		{name: "scan", ai: true, logs: true, transmission: aianalysis.LogTransmissionSignals},
		{name: "nologs", ai: true, incident: true, transmission: aianalysis.LogTransmissionExcerpts},
		{name: "disabled", logs: true},
	}
	for _, c := range configs {
		srv, _, h := investigationBrowserFixture(t)
		srv.logsEnabled = c.logs
		if c.ai {
			p, err := aianalysis.NewAIProvider(aianalysis.Config{Enabled: true, Provider: aianalysis.ProviderOpenAI,
				APIKey: "FAKE-API-KEY-NEVER-DISPLAY", AllowLoopbackHTTP: true, Model: "fixture-model",
				BaseURL: provider + "/v1", Timeout: invProviderTimeout})
			if err != nil {
				t.Fatal(err)
			}
			srv.aiProvider, srv.aiRuntime = p, newWarRoomAIRuntime(aianalysis.ProviderOpenAI, "fixture-model")
			srv.incidentEvidenceEnabled, srv.logTransmission = c.incident, c.transmission
			// A short window lets the checks see the cooldown and then pass it.
			srv.aiOperationCooldown = newAIOperationCooldown(1500*time.Millisecond, time.Now)
		}
		state := srv.getState("east")
		invPublishAIEvidence(state.scan, "")
		c.srv, c.original = srv, state.scan
		mux := http.NewServeMux()
		mux.Handle("/", h)
		// Test-only: change what the latest scan publishes for the checkout pod.
		mux.HandleFunc("/__test/scan", func(w http.ResponseWriter, r *http.Request) {
			next := *c.original
			switch r.URL.Query().Get("change") {
			case "pod":
				invPublishAIEvidence(&next, "replaced")
			case "event":
				invPublishAIEvidence(&next, "event")
			case "inactive":
				invPublishAIEvidence(&next, "")
				audit := *next.wasteAudit
				audit.StalePods = nil
				for _, p := range c.original.wasteAudit.StalePods {
					if p.Name != invCheckout {
						audit.StalePods = append(audit.StalePods, p)
					}
				}
				next.wasteAudit = &audit
			default:
				invPublishAIEvidence(&next, "")
			}
			state.mu.Lock()
			state.scan = &next
			state.mu.Unlock()
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)
		c.url = ts.URL
	}
	return configs
}

// invPublishAIEvidence adds what a scan publishes for AI evidence: the pods'
// ownership, resolved from the fixture's ReplicaSets as a pass resolves it,
// and the pod and event index. change "replaced" publishes the checkout pod
// under a new UID; "event" adds an event reason to it.
func invPublishAIEvidence(scan *clusterScan, change string) {
	var pods []*corev1.Pod
	var events []*corev1.Event
	var replicaSets []*appsv1.ReplicaSet
	for _, obj := range invClusterObjects() {
		switch o := obj.(type) {
		case *corev1.Pod:
			if change == "replaced" && o.Name == invCheckout {
				o.UID = types.UID(invCheckout + "-replacement-uid")
			}
			pods = append(pods, o)
		case *appsv1.ReplicaSet:
			replicaSets = append(replicaSets, o)
		case *corev1.Event:
			events = append(events, o)
		}
	}
	if change == "event" {
		events = append(events, invEvent(invCheckout, "app", "Warning", "Unhealthy", "Liveness probe failed: HTTP probe failed with statuscode: 500", 2, 10*time.Second))
	}
	scan.owners = ownership.NewIndex(replicaSets, []*batchv1.Job{})
	scan.podIdentities = scan.owners.ResolvePods(pods)
	workloads := map[string]models.WorkloadRef{}
	for key, id := range scan.podIdentities {
		if id.Evidence == ownership.Controlled {
			workloads[key] = models.WorkloadRef{Kind: id.Kind, Name: id.Name, Namespace: id.Namespace}
		}
	}
	scan.PodWorkloads = workloads
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex(pods, events, true, true, time.Now())
}

// TestInvestigationAIBrowser drives the AI Analysis tab in headless Chrome
// through the real middleware, templates and scripts. It is opt-in:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run Browser
//
// OPSCART_SCREENSHOTS=<dir> also writes review screenshots there.
func TestInvestigationAIBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	fake := &invFakeProvider{}
	fake.mode.Store("")
	provider := httptest.NewServer(fake)
	defer provider.Close()
	args := []string{"testdata/investigation_ai_browser.mjs", chrome, t.TempDir(), provider.URL}
	for _, c := range investigationAIBrowserFixture(t, provider.URL) {
		args = append(args, c.name+"="+c.url)
	}
	cmd := exec.Command(node, args...)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
