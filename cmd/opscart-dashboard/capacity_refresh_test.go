package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func publishCapacity(srv *server, cluster string, recs ...analyzer.NodeOptimizationRecommendation) {
	state := srv.getState(cluster)
	state.mu.Lock()
	state.scan = scanWithRecommendations(recs...)
	state.mu.Unlock()
}

func capacityPageHTML(srv *server, target string) string {
	out := httptest.NewRecorder()
	srv.handleInfrastructurePage(out, httptest.NewRequest("GET", target, nil))
	return out.Body.String()
}

// A newer snapshot published after the page loaded must not make candidate
// outcomes unreadable, and lazy placements must refuse to mix generations
// while offering a reload of the same cluster, tab, pool and filter.
func TestCapacityExpansionAfterSnapshotPublication(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "apps")
	rec.Assignments = []analyzer.NodeOptimizationRecommendationAssignment{{Namespace: "ns", PodName: "pod", SourceNode: "node-a", DestinationNode: "node-b"}}
	publishCapacity(srv, "one", rec)
	page := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=one&result=feasible&pool_id="+url.QueryEscape(rec.PoolID))

	newer := rec
	newer.Model.Snapshot.Generation = 43
	publishCapacity(srv, "one", newer)

	if !strings.Contains(page, `class="capacity-candidate-content"><div class="capacity-scroll">`) || !strings.Contains(page, "Stopped after first feasible candidate") {
		t.Fatal("candidate outcomes are not rendered from the page snapshot")
	}
	stale := httptest.NewRecorder()
	srv.handleCapacityPlacements(stale, httptest.NewRequest("GET", "/infrastructure/capacity-placements?cluster=one&generation=42&pool_id="+url.QueryEscape(rec.PoolID), nil))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale placements status = %d, want 409", stale.Code)
	}
	refresh := `data-refresh="/infrastructure?cluster=one&amp;pool_id=` + url.QueryEscape(rec.PoolID) + `&amp;result=feasible&amp;tab=capacity#capacity-`
	if !strings.Contains(page, refresh) {
		t.Fatalf("page lacks a refresh link preserving cluster, tab, pool and filter; want %s", refresh)
	}
}

func TestCapacitySkippedPoolCandidatesNeedNoRequest(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationInsufficientEvidence, "data")
	rec.EvaluatedCandidateCount = 0
	for i := range rec.CandidateOutcomes {
		rec.CandidateOutcomes[i] = analyzer.NodeOptimizationCandidateOutcome{Node: rec.CandidateOutcomes[i].Node, Classification: analyzer.NodeOptimizationClassificationNotEvaluated, NotEvaluatedReason: analyzer.NodeOptimizationNotEvaluatedInsufficientEvidence}
	}
	publishCapacity(srv, "one", rec)
	page := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID))
	if strings.Count(page, `data-label="Explanation">Required scheduling evidence unavailable`) != 3 {
		t.Fatal("want three inline not-evaluated candidates")
	}
	for _, unwanted := range []string{"/infrastructure/capacity-candidates", "/infrastructure/capacity-placements", "Open to load"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("skipped pool references lazy evidence %q", unwanted)
		}
	}
}

func TestCapacityClusterAndPoolSwitching(t *testing.T) {
	srv, _ := reviewServer(t, "one", "two")
	one := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "apps")
	two := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "batch")
	two.Model.Snapshot.ClusterID = "two"
	two.CandidateOutcomes[0].Node = "two-only-node"
	publishCapacity(srv, "one", one)
	publishCapacity(srv, "two", two)

	crossed := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=two&pool_id="+url.QueryEscape(one.PoolID))
	if strings.Contains(crossed, "capacity-detail-row") {
		t.Fatal("another cluster's pool opened")
	}
	own := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=two&pool_id="+url.QueryEscape(two.PoolID))
	if !strings.Contains(own, "two-only-node") || !strings.Contains(own, "capacity-detail-row") {
		t.Fatal("cluster two pool did not render its own candidates")
	}
	other := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=two&pool_id="+url.QueryEscape(two.PoolID)+"x")
	if strings.Contains(other, "capacity-detail-row") {
		t.Fatal("an unknown pool identity opened a detail")
	}
	fragment := httptest.NewRecorder()
	srv.handleCapacityCandidates(fragment, httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=two&generation=42&pool_id="+url.QueryEscape(one.PoolID), nil))
	if fragment.Code != http.StatusNotFound {
		t.Fatalf("cross-cluster fragment status = %d, want 404", fragment.Code)
	}
}

func TestCapacityDiagnosticsAreHumanReadable(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationInsufficientEvidence, "data")
	rec.CurrentNodeCount, rec.TotalCandidateCount = 5, 5
	rec.Summary = "analyzer summary text"
	rec.CandidateOutcomes[0].ReasonCode = "host_port_conflict"
	rec.CheckResults = []analyzer.NodeOptimizationCheckResult{
		{Check: analyzer.NodeOptimizationCheckHostPorts, Outcome: analyzer.NodeOptimizationCheckInsufficientEvidence},
		{Check: analyzer.NodeOptimizationCheckSupportedSemantics, Outcome: analyzer.NodeOptimizationCheckUnsupported},
	}
	rec.ConfigurationWarnings = []string{"1 bound Azure Files PersistentVolumeClaim names a different StorageClass than its PersistentVolume"}
	capacityBrowserInsufficientEvidence(&rec)
	rec.Constraints.AffectedPodCount = 4
	publishCapacity(srv, "one", rec)
	page := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID))

	for _, want := range []string{
		"data · Capacity simulation · 5 → 4 nodes",
		`<span class="capacity-badge capacity-uncertain">Insufficient evidence</span>`,
		"4 Pods have scheduling or storage constraints that OpsCart cannot fully evaluate",
		"Resource capacity observations are available. Placement feasibility remains unknown.",
		"4 Pods with constraints OpsCart cannot fully evaluate",
		"Scheduling constraints — <span class=\"capacity-uncertain\">· Partially supported</span>",
		"Host ports — ",
		"Host ports conflicted in the modeled placement",
		"Configuration warning: 1 bound Azure Files PersistentVolumeClaim",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page missing %q", want)
		}
	}
	for _, unwanted := range []string{"supported_scheduling_semantics", "host_port_conflict", "host port conflict", "analyzer summary text"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("page shows %q", unwanted)
		}
	}
}
