package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestMultiClusterBrowser drives War Room and Incidents with 714 findings
// from 11 clusters in headless Chrome. Opt-in, like the other browser tests.
// OPSCART_MULTI_CLUSTER_SCREENSHOTS keeps the screenshots.
func TestMultiClusterBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	shots := os.Getenv("OPSCART_MULTI_CLUSTER_SCREENSHOTS")
	if shots == "" {
		shots = filepath.Join(t.TempDir(), "screenshots")
	}
	if err := os.MkdirAll(shots, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(multiClusterFixture(t, 11).newMux())
	defer ts.Close()
	crowded := httptest.NewServer(multiClusterFixture(t, 50).newMux())
	defer crowded.Close()
	cmd := exec.Command(node, "testdata/multi_cluster_browser.mjs", ts.URL, crowded.URL, chrome, t.TempDir(), shots)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
