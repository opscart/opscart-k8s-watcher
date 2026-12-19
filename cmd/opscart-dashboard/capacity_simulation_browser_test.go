package main

import (
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func TestCapacitySimulationBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome required")
	}
	srv, mux := reviewServer(t, "one", "two")
	classes := []analyzer.NodeOptimizationClassification{analyzer.NodeOptimizationClassificationFeasible, analyzer.NodeOptimizationClassificationBlocked, analyzer.NodeOptimizationClassificationInconclusive, analyzer.NodeOptimizationClassificationInsufficientEvidence, analyzer.NodeOptimizationClassificationNoApplicableCandidate}
	names := []string{"applications", "workers", "batch", "data", "system"}
	recs := make([]analyzer.NodeOptimizationRecommendation, 0, len(classes))
	for i, c := range classes {
		rec := capacityFixture(c, names[i])
		rec.Model.Snapshot.PublishedAt = time.Now().Add(-time.Minute)
		rec.Summary = "Modeled result for " + names[i]
		if c == analyzer.NodeOptimizationClassificationFeasible {
			rec.RetainedCPUCapacityMilli = 4000
			rec.CPUHeadroomMilli = 1000
			rec.RetainedMemoryCapacityBytes = 8 << 30
			rec.MemoryHeadroomBytes = 2 << 30
			slots := int64(2)
			rec.PodSlotHeadroom = &slots
			rec.RetainedPodCapacity = 8
			rec.Assignments = []analyzer.NodeOptimizationRecommendationAssignment{{Namespace: "apps", PodName: "api", SourceNode: "node-a", DestinationNode: "node-b"}, {Namespace: "apps", PodName: "web", SourceNode: "node-b", DestinationNode: "node-b"}}
		}
		if c == analyzer.NodeOptimizationClassificationBlocked {
			rec.ProofScope = analyzer.NodeOptimizationProofScopeAllCandidates
			rec.Blockers = []analyzer.NodeOptimizationRecommendationReason{{Message: "Pod slots are short", Shortfalls: []analyzer.NodeOptimizationShortfall{{Resource: "pods", Requested: 83, Available: 80, Amount: 3}}}}
		}
		if c == analyzer.NodeOptimizationClassificationInconclusive {
			rec.BudgetExhausted = true
		}
		recs = append(recs, rec)
	}
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scanWithRecommendations(recs...)
	state.observation.CompletedAt = time.Now()
	state.mu.Unlock()
	other := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "other-cluster-only")
	other.Model.Snapshot.ClusterID = "two"
	state = srv.getState("two")
	state.mu.Lock()
	state.scan = scanWithRecommendations(other)
	state.observation.CompletedAt = time.Now()
	state.mu.Unlock()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	output := os.Getenv("OPSCART_REL1C_SCREENSHOTS")
	if output == "" {
		output = t.TempDir()
	}
	cmd := exec.Command(node, "testdata/capacity_simulation_browser.mjs", ts.URL, chrome, t.TempDir(), output)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	raw, err := cmd.CombinedOutput()
	t.Log(string(raw))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
