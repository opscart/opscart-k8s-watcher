package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// incidentsBrowserFixture serves a synthetic registry: "east" reports with
// one workload holding an Active and a Reopened finding, a resolved record,
// node and namespace findings and enough workloads for two pages; "west" is
// stale. Every record goes through the store's real write path.
func incidentsBrowserFixture(t *testing.T) (*server, http.Handler) {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	srv, fx := newIncidentFixture(t, "east", "west")
	crash := podIncident("payments", "checkout-api-7d9f8c6b5-aaaaa", store.IssueCrashLoop, "critical")
	probe := podIncident("payments", "checkout-api-7d9f8c6b5-bbbbb", store.IssueProbeFailure, "high")
	resolved := podIncident("inventory", "inventory-sync-6c8d9-x2k4p", store.IssueImagePullBackOff, "high")
	others := []store.IncidentData{crash,
		podIncident("payments", "fraud-detection-5fc85b778-vtrg5", store.IssueOOMKilled, "high"),
		podIncident("sandbox", "namespace", store.IssueUnprotectedNamespace, "high"),
		{Fingerprint: "cluster/Node/worker-1/Ready", Resource: "worker-1", IssueType: "Ready",
			Severity: "critical", DetailsJSON: `{}`},
	}
	for i := 0; i < 24; i++ {
		others = append(others, podIncident("batch", fmt.Sprintf("worker-%02d-7d9f8c6b5-q%03d", i, i),
			store.IssueHighRestartCount, "medium"))
	}
	all := append(append([]store.IncidentData{}, others...), probe, resolved)
	upsertIncidents(t, fx.db, "east", all...)
	reopenIncident(t, fx, "east", probe, append(append([]store.IncidentData{}, others...), resolved)...)
	resolveDone(t, fx, "east", resolved, append(append([]store.IncidentData{}, others...), probe)...)
	upsertIncidents(t, fx.db, "west", podIncident("media", "transcoder-5d8f7c9b6-xk2lp",
		store.IssueCrashLoop, "critical"))

	now := time.Now()
	live := analyzer.StalePod{Name: crash.Resource, Namespace: crash.Namespace, Kind: analyzer.StalePodZombie,
		Status: "CrashLoopBackOff", Severity: "critical", RestartCount: 41}
	setReporting(srv, "east", scanWith(now, []analyzer.StalePod{live}), now)
	setReporting(srv, "west", scanWith(now, nil), now.Add(-2*staleAfter))
	return srv, srv.newMux()
}

// TestIncidentsBrowser drives the Incidents page in headless Chrome. Opt-in,
// like TestResourceEfficiencyBrowser:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run Browser
func TestIncidentsBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	_, mux := incidentsBrowserFixture(t)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	cmd := exec.Command(node, "testdata/incidents_browser.mjs", ts.URL, chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
