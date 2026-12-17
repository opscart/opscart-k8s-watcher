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
)

// browserAudit has more than one page of resources, unknown age and
// capacity, zero replicas and several namespaces.
func browserAudit() *analyzer.WasteAudit {
	a := &analyzer.WasteAudit{
		ScannedAt: time.Now().Add(-time.Minute),
		OrphanedPVCs: []analyzer.OrphanedPVC{
			{Name: "ledger-data", Namespace: "payments", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 50 << 30, AgeDays: 120},
			{Name: "ledger-archive", Namespace: "payments", Status: analyzer.PVCNeverBound, AgeDays: 14},
			{Name: "scratch", Namespace: "analytics", Status: analyzer.PVCReleased, RequestKnown: true, RequestedBytes: 200 << 30, AgeDays: 300},
			{Name: "cache", Namespace: "analytics", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 512 << 20, AgeDays: 45},
		},
		StaleJobs: []analyzer.StaleJob{
			{Name: "nightly", Namespace: "analytics", IsCronJob: true, JobStatus: "NeverScheduled", AgeDays: 95},
			{Name: "nightly", Namespace: "analytics", IsCronJob: true, JobStatus: "NoHistoryLimit", AgeDays: 95},
			{Name: "migrate", Namespace: "batch", JobStatus: "Completed", CompletionTimeKnown: true, AgeDays: 21},
		},
		ZeroReplicaWorkloads: []analyzer.ZeroReplicaWorkload{
			{Name: "legacy-gateway", Namespace: "payments", Kind: "Deployment", AgeDays: 210},
			{Name: "batch-runner", Namespace: "analytics", Kind: "StatefulSet", AgeDays: 90},
		},
	}
	for i := 0; i < 24; i++ {
		a.OldReplicaSets = append(a.OldReplicaSets, analyzer.OldReplicaSet{
			Name: fmt.Sprintf("web-%02d", i), Namespace: "storefront", OwnerDeployment: "web", AgeDays: 10 + i})
	}
	return a
}

func browserBinary() string {
	if path := os.Getenv("OPSCART_CHROME"); path != "" {
		return path
	}
	if mac := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"; fileExists(mac) {
		return mac
	}
	for _, name := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// TestResourceEfficiencyBrowser drives the real page in headless Chrome. It is
// opt-in because it needs Node 22+ (built-in WebSocket) and Chrome:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run Browser
func TestResourceEfficiencyBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	srv, mux := reviewServer(t, "one", "single", "large", "empty")
	setReviewScan(srv, "one", browserAudit())
	// Chart edge cases: one finding, a large count, and no findings at all.
	setReviewScan(srv, "single", &analyzer.WasteAudit{ScannedAt: time.Now(),
		OrphanedPVCs: []analyzer.OrphanedPVC{{Name: "only", Namespace: "solo", Status: analyzer.PVCNeverBound}}})
	large := &analyzer.WasteAudit{ScannedAt: time.Now()}
	for i := 0; i < 1250; i++ {
		large.OldReplicaSets = append(large.OldReplicaSets, analyzer.OldReplicaSet{
			Name: fmt.Sprintf("api-%04d", i), Namespace: "a-very-long-namespace-name-for-layout-checks",
			OwnerDeployment: "api", AgeDays: i % 400})
	}
	setReviewScan(srv, "large", large)
	setReviewScan(srv, "empty", &analyzer.WasteAudit{ScannedAt: time.Now()})
	h := http.NewServeMux()
	h.Handle("/", mux)
	// Test-only: a new scan in which a selected resource has disappeared.
	h.HandleFunc("/__test/rescan", func(w http.ResponseWriter, r *http.Request) {
		a := browserAudit()
		a.OrphanedPVCs = a.OrphanedPVCs[1:]
		setReviewScan(srv, "one", a)
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewServer(h)
	defer ts.Close()
	cmd := exec.Command(node, "testdata/resource_efficiency_browser.mjs", ts.URL, chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
