package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

func TestFleetWarRoomBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	now := time.Now()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clusters := []string{"east", "west", "aks-production-very-long-region-cluster-01", "south", "healthy", "stale", "unavailable", "connecting"}
	srv := &server{clusterList: clusters, states: map[string]*dashboardState{}, db: db, kubectlContexts: map[string]string{}, auth: &authConfig{username: "review", password: "synthetic"}, kubeClientFor: func(string, *apiCounters) (kubernetes.Interface, error) { return fake.NewSimpleClientset(), nil }}
	for _, cluster := range clusters {
		state := &dashboardState{ctx: cluster}
		switch cluster {
		case "east", "west", "aks-production-very-long-region-cluster-01", "south", "healthy", "stale":
			state.scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{}}
			if cluster != "healthy" {
				pod := "checkout-0"
				severity := "critical"
				if cluster == "aks-production-very-long-region-cluster-01" {
					pod, severity = "billing-0", "high"
				}
				state.scan.wasteAudit.StalePods = []analyzer.StalePod{{Name: pod, Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: severity, RestartCount: 7}}
			}
			state.observation.CompletedAt = now
			if cluster == "stale" {
				state.observation.CompletedAt = now.Add(-2 * staleAfter)
			}
		case "unavailable":
			state.initFailure = acquisition.FailureUnreachable
		}
		srv.states[cluster] = state
		srv.kubectlContexts[cluster] = cluster
	}
	ts := httptest.NewServer(srv.newMux())
	defer ts.Close()
	shots := os.Getenv("OPSCART_MC01_SCREENSHOTS")
	if shots == "" {
		shots = filepath.Join(t.TempDir(), "screenshots")
	}
	if err := os.MkdirAll(shots, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "testdata/warroom_fleet_browser.mjs", ts.URL, chrome, t.TempDir(), shots)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
