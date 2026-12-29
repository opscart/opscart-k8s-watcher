package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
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
	args := []string{"testdata/evidence_to_send_browser.mjs", chrome, t.TempDir(), provider.URL}
	proxy := healthy(istioProxyContainerName)
	proxy.RestartCount = 1
	proxy.LastTerminationState.Terminated = endedRun("Completed", 0, 3*time.Hour, 2*time.Hour, "proxy-prev")
	for name, tc := range map[string]struct{ first, state string }{
		"identified": {istioProxyContainerName, "waiting"}, "proxyfirst": {istioProxyContainerName, "running"}, "appfirst": {"app", "running"},
	} {
		names := []string{"app", istioProxyContainerName}
		if tc.first == istioProxyContainerName {
			names = []string{istioProxyContainerName, "app"}
		}
		h, _, _ := newChoiceHarness(t, names, choiceStatus("app", tc.state), proxy)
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
	cmd := exec.Command(node, args...)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=operator:test-password")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
