package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	corev1 "k8s.io/api/core/v1"
)

// TestEvidenceToSendBrowser drives Evidence to send, approval and the
// outbound request in headless Chrome against a synthetic provider on
// loopback. Opt-in, as TestInvestigationAIBrowser.
func TestEvidenceToSendBrowser(t *testing.T) {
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
	profile, err := os.MkdirTemp("", "evidence-browser-")
	if err != nil {
		t.Fatal(err)
	}
	// Chrome's helpers may write for a moment after it exits.
	t.Cleanup(func() {
		for range 50 {
			if os.RemoveAll(profile) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Errorf("cannot remove %s", profile)
	})
	args := []string{"testdata/evidence_to_send_browser.mjs", chrome, profile, provider.URL}
	proxy := healthy(istioProxyContainerName)
	proxy.RestartCount = 1
	proxy.LastTerminationState.Terminated = endedRun("Completed", 0, 3*time.Hour, 2*time.Hour, "proxy-prev")
	app, worker := choiceStatus("app", "running"), choiceStatus("worker", "running")
	for name, tc := range map[string]struct {
		names    []string
		statuses []corev1.ContainerStatus
	}{
		"waiting":    {[]string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{proxy, choiceStatus("app", "waiting")}},
		"running":    {[]string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{proxy, app}},
		"proxyfirst": {[]string{istioProxyContainerName, "app", "worker"}, []corev1.ContainerStatus{proxy, app, worker}},
		"appfirst":   {[]string{"app", "worker", istioProxyContainerName}, []corev1.ContainerStatus{app, worker, proxy}},
	} {
		h, _, _ := newChoiceHarness(t, tc.names, tc.statuses...)
		p, err := aianalysis.NewAIProvider(aianalysis.Config{Enabled: true, Provider: aianalysis.ProviderOpenAI, APIKey: "FAKE-API-KEY",
			AllowLoopbackHTTP: true, Model: "fixture-model", BaseURL: provider.URL + "/v1", Timeout: invProviderTimeout})
		if err != nil {
			t.Fatal(err)
		}
		h.srv.aiProvider, h.srv.aiRuntime = p, newWarRoomAIRuntime(aianalysis.ProviderOpenAI, "fixture-model")
		ts := httptest.NewServer(h.srv.newMux())
		defer ts.Close()
		args = append(args, name+"="+ts.URL)
	}
	// The same refused login under each disclosure mode.
	for name, mode := range map[string]aianalysis.DisclosureMode{"strict": aianalysis.DisclosureStrict, "balanced": aianalysis.DisclosureBalanced} {
		h, scan, _ := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
		h.readLog = func(*corev1.PodLogOptions) string { return stampedLog(balancedLog) }
		scan.serviceNames = map[string][]string{"payments": {"orders-db"}}
		h.srv.aiProvider, h.srv.aiRuntime = previewProvider(t, provider.URL+"/v1", "fixture-model"), newWarRoomAIRuntime(aianalysis.ProviderOpenAI, "fixture-model")
		h.srv.disclosureMode = mode
		ts := httptest.NewServer(h.srv.newMux())
		defer ts.Close()
		args = append(args, name+"="+ts.URL)
	}
	cmd := exec.Command(node, args...)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=operator:test-password")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
