package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func capacityFixture(class analyzer.NodeOptimizationClassification, pool string) analyzer.NodeOptimizationRecommendation {
	key := analyzer.CostPoolKey{PoolName: pool}
	return analyzer.NodeOptimizationRecommendation{PoolKey: key, PoolID: analyzer.NodeOptimizationPoolID(key), Classification: class,
		CurrentNodeCount: 3, TotalCandidateCount: 3, EvaluatedCandidateCount: 2, CandidateRemovedNode: "node-a", PodsAssigned: 2,
		Model: analyzer.NodeOptimizationSimulationModel{Algorithm: analyzer.NodeOptimizationAlgorithm, AlgorithmVersion: analyzer.NodeOptimizationAlgorithmVersion,
			Snapshot: analyzer.NodeOptimizationSnapshotMetadata{ClusterID: "one", Generation: 42, PublishedAt: time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)}},
		CandidateOutcomes: []analyzer.NodeOptimizationCandidateOutcome{{Node: "node-a", Evaluated: true, Classification: class}, {Node: "node-b", Evaluated: true, Classification: class}, {Node: "node-c", Classification: analyzer.NodeOptimizationClassificationNotEvaluated, NotEvaluatedReason: analyzer.NodeOptimizationNotEvaluatedFeasibleFound}},
	}
}
func TestCapacitySimulationClassifications(t *testing.T) {
	cases := []struct {
		class analyzer.NodeOptimizationClassification
		label string
	}{{"feasible", "Feasible"}, {"blocked", "Blocked"}, {"inconclusive", "Inconclusive"}, {"insufficient_evidence", "Insufficient evidence"}, {"no_applicable_candidate", "No candidate"}}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			rec := capacityFixture(tc.class, "workers")
			if got := buildCapacityPool(rec, "one"); got.Label != tc.label || got.Tried != "2 of 3" {
				t.Fatalf("unexpected view: %+v", got)
			}
		})
	}
}
func TestCapacitySimulationShortfallsAndHeadroom(t *testing.T) {
	rec := capacityFixture(analyzer.NodeOptimizationClassificationBlocked, "workers")
	rec.ProofScope = analyzer.NodeOptimizationProofScopeAllCandidates
	rec.Blockers = []analyzer.NodeOptimizationRecommendationReason{{Code: "aggregate", Shortfalls: []analyzer.NodeOptimizationShortfall{{Resource: "cpu_milli", Requested: 9000, Available: 8000, Amount: 1000}, {Resource: "memory_bytes", Requested: 12 << 30, Available: 10 << 30, Amount: 2 << 30}, {Resource: "pods", Requested: 83, Available: 80, Amount: 3}}}}
	p := buildCapacityPool(rec, "one")
	if len(p.Reasons[0].Shortfalls) != 3 || p.Reasons[0].Shortfalls[2].Amount != "3" || !strings.Contains(p.ProofScope, "every candidate") {
		t.Fatalf("shortfall or scope missing: %+v", p)
	}
	h := capacityHeadroomView("CPU", 1000, 4000, "cpu_milli")
	if h.Percent != "25" || !h.HasPercent || capacityHeadroomView("CPU", 0, 0, "cpu_milli").HasPercent {
		t.Fatal("incorrect headroom denominator")
	}
}
func TestCapacitySimulationPageEscapesAndScopes(t *testing.T) {
	srv, _ := reviewServer(t, "one", "two")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, `<script>alert(1)</script>`)
	rec.Assignments = []analyzer.NodeOptimizationRecommendationAssignment{{Namespace: "ns", PodName: "<img src=x>", SourceNode: "a", DestinationNode: "b"}}
	scan := scanWithRecommendations(rec)
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scan
	state.mu.Unlock()
	req := httptest.NewRequest("GET", "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID), nil)
	out := httptest.NewRecorder()
	srv.serveCapacitySimulation(out, req, "one", scan, false)
	body := out.Body.String()
	for _, s := range []string{"Pool consolidation", "Capacity simulation", "Generation: 42", "View all placements", "&lt;script&gt;"} {
		if !strings.Contains(body, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("unescaped pool name")
	}
	rec.Model.Snapshot.ClusterID = "two"
	scan.nodeOptimization = []analyzer.NodeOptimizationRecommendation{rec}
	out = httptest.NewRecorder()
	srv.serveCapacitySimulation(out, req, "one", scan, false)
	if strings.Contains(out.Body.String(), "View all placements") {
		t.Fatal("cross-cluster result rendered")
	}
}
func TestCapacityCandidateReasonsAndChecks(t *testing.T) {
	if got := capacityCandidateReason(analyzer.NodeOptimizationCandidateOutcome{NotEvaluatedReason: analyzer.NodeOptimizationNotEvaluatedFeasibleFound}); got != "Stopped after first feasible candidate" {
		t.Fatal(got)
	}
	if l, _ := capacityCheckOutcome(analyzer.NodeOptimizationCheckNotEvaluated); l != "Not evaluated" {
		t.Fatal(l)
	}
}

func TestCapacitySimulationWarningsAndCandidateIdentity(t *testing.T) {
	a := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "shared")
	b := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "shared")
	b.PoolKey.Region = "other"
	b.PoolID = analyzer.NodeOptimizationPoolID(b.PoolKey)
	if buildCapacityPool(a, "one").ID == buildCapacityPool(b, "one").ID {
		t.Fatal("duplicate display names share an expansion ID")
	}
	a.Disclosure.CandidateUnavailable = true
	a.Disclosure.StaticPods = []string{"system/static"}
	a.Disclosure.UnavailableRetainedNodes = []string{"retained-a"}
	p := buildCapacityPool(a, "one")
	if len(p.Warnings) != 3 || !strings.Contains(p.Warnings[0], "healthy node") || !strings.Contains(p.Warnings[1], "static Pods") {
		t.Fatalf("missing prominent warnings: %+v", p.Warnings)
	}
}
func TestCapacitySimulationBudgetAndChecks(t *testing.T) {
	rec := capacityFixture(analyzer.NodeOptimizationClassificationInconclusive, "batch")
	rec.BudgetExhausted = true
	rec.CandidateOutcomes[2].NotEvaluatedReason = analyzer.NodeOptimizationNotEvaluatedBudgetExhausted
	rec.CheckResults = []analyzer.NodeOptimizationCheckResult{{Check: analyzer.NodeOptimizationCheckCPUCapacity, Outcome: analyzer.NodeOptimizationCheckPassed}, {Check: analyzer.NodeOptimizationCheckTopologySpread, Outcome: analyzer.NodeOptimizationCheckNotEvaluated}, {Check: analyzer.NodeOptimizationCheckNodeSelector, Outcome: analyzer.NodeOptimizationCheckUnsupported}}
	p := buildCapacityPool(rec, "one")
	if p.Finding != "Simulation work budget reached" || p.Candidates[2].Explanation != "Simulation work budget reached" {
		t.Fatalf("budget evidence missing: %+v", p)
	}
	if p.Checks[0].Icon != "✓" || p.Checks[1].Icon == "✓" || p.Checks[2].Icon == "✓" {
		t.Fatalf("misleading check icons: %+v", p.Checks)
	}
	rec.Classification = analyzer.NodeOptimizationClassificationNoApplicableCandidate
	rec.CurrentNodeCount = 1
	if got := buildCapacityPool(rec, "one").Scenario; got != "1 node" {
		t.Fatal(got)
	}
}
func TestCapacityPlacementFragmentEscapesAndFilters(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "apps")
	rec.Assignments = []analyzer.NodeOptimizationRecommendationAssignment{{Namespace: "<script>", PodName: "pod", SourceNode: "a", DestinationNode: "b"}, {Namespace: "ns", PodName: "same", SourceNode: "b", DestinationNode: "b"}}
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scanWithRecommendations(rec)
	state.mu.Unlock()
	req := httptest.NewRequest("GET", "/infrastructure/capacity-placements?cluster=one&generation=42&pool_id="+url.QueryEscape(rec.PoolID), nil)
	out := httptest.NewRecorder()
	srv.handleCapacityPlacements(out, req)
	body := out.Body.String()
	if out.Code != 200 || !strings.Contains(body, `data-moved="true"`) || !strings.Contains(body, `data-moved="false"`) || !strings.Contains(body, "&lt;script&gt;") || strings.Contains(body, "<script>") {
		t.Fatalf("bad placement fragment: %d %s", out.Code, body)
	}
	req = httptest.NewRequest("GET", "/infrastructure/capacity-placements?cluster=one&generation=42&pool_id=other", nil)
	out = httptest.NewRecorder()
	srv.handleCapacityPlacements(out, req)
	if out.Code != 404 {
		t.Fatalf("cross-pool lookup: %d", out.Code)
	}
}

func TestCapacityCandidateFragmentScopesAndEscapes(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "apps")
	rec.CandidateOutcomes[0].Node = "<img src=x>"
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scanWithRecommendations(rec)
	state.mu.Unlock()
	req := httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=one&generation=42&pool_id="+url.QueryEscape(rec.PoolID), nil)
	out := httptest.NewRecorder()
	srv.handleCapacityCandidates(out, req)
	if out.Code != 200 || !strings.Contains(out.Body.String(), "Stopped after first feasible candidate") || !strings.Contains(out.Body.String(), "&lt;img src=x&gt;") || strings.Contains(out.Body.String(), "<img src=x>") {
		t.Fatalf("candidate fragment invalid: %d %s", out.Code, out.Body.String())
	}
	req = httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=one&generation=42&pool_id=other", nil)
	out = httptest.NewRecorder()
	srv.handleCapacityCandidates(out, req)
	if out.Code != 404 {
		t.Fatalf("wrong pool accepted: %d", out.Code)
	}
}

// Lazy fragments are pinned to the snapshot generation of the page that
// links them, and never present columns that are unavailable for every row.
func TestCapacityFragmentsArePinnedToRenderedGeneration(t *testing.T) {
	srv, _ := reviewServer(t, "one")
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "apps")
	rec.Assignments = []analyzer.NodeOptimizationRecommendationAssignment{{Namespace: "ns", PodName: "pod", SourceNode: "a", DestinationNode: "b"}}
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scanWithRecommendations(rec)
	state.mu.Unlock()
	page := httptest.NewRecorder()
	srv.handleInfrastructurePage(page, httptest.NewRequest("GET", "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID), nil))
	if !strings.Contains(page.Body.String(), "/infrastructure/capacity-placements?cluster=one&amp;generation=42&amp;pool_id=") {
		t.Error("capacity-placements link does not carry the rendered generation")
	}
	// Candidate outcomes are rendered from the page's own snapshot.
	if strings.Contains(page.Body.String(), "/infrastructure/capacity-candidates?") || !strings.Contains(page.Body.String(), "Stopped after first feasible candidate") {
		t.Error("candidate outcomes are not rendered inline from the page snapshot")
	}
	for _, tc := range []struct {
		path    string
		handler func(http.ResponseWriter, *http.Request)
	}{{"capacity-placements", srv.handleCapacityPlacements}, {"capacity-candidates", srv.handleCapacityCandidates}} {
		base := "/infrastructure/" + tc.path + "?cluster=one&pool_id=" + url.QueryEscape(rec.PoolID)
		stale := httptest.NewRecorder()
		tc.handler(stale, httptest.NewRequest("GET", base+"&generation=41", nil))
		if stale.Code != http.StatusConflict {
			t.Errorf("%s accepted a different generation: %d", tc.path, stale.Code)
		}
		for generation, want := range map[string]int{"": 400, "&generation=abc": 400, "&generation=-1": 400, "&generation=4.2": 400, "&generation=99999999999999999999999": 400} {
			bad := httptest.NewRecorder()
			tc.handler(bad, httptest.NewRequest("GET", base+generation, nil))
			if bad.Code != want {
				t.Errorf("%s generation %q: status %d, want %d", tc.path, generation, bad.Code, want)
			}
		}
		current := httptest.NewRecorder()
		tc.handler(current, httptest.NewRequest("GET", base+"&generation=42", nil))
		if current.Code != http.StatusOK {
			t.Errorf("%s rejected the rendered generation: %d", tc.path, current.Code)
		}
	}
	out := httptest.NewRecorder()
	srv.handleCapacityPlacements(out, httptest.NewRequest("GET", "/infrastructure/capacity-placements?cluster=one&generation=42&pool_id="+url.QueryEscape(rec.PoolID), nil))
	if strings.Contains(out.Body.String(), "Unavailable") || strings.Contains(out.Body.String(), "CPU request") {
		t.Errorf("placement table presents an always-unavailable column: %s", out.Body.String())
	}
}

// Per-node allocatable differences are disclosed once, with a spread precise
// enough to show KiB differences that GB rounding hides.
func TestCapacityAllocatableDifferenceIsDisclosed(t *testing.T) {
	const ki = int64(1) << 10
	varying := analyzer.NodeOptimizationNodeAllocatable{Known: true, PodsKnown: true,
		CPUMilli:    analyzer.NodeOptimizationAllocatableRange{Min: 47420, Max: 47420},
		MemoryBytes: analyzer.NodeOptimizationAllocatableRange{Min: 195444636 * ki, Max: 195444644 * ki},
		Pods:        analyzer.NodeOptimizationAllocatableRange{Min: 110, Max: 110}}
	rec := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "user")
	rec.NodeAllocatable = varying
	want := "Node allocatable differs within this pool: memory 186.4 GB to 186.4 GB (8 KiB apart). Each node is evaluated with its own allocatable resources."
	if got := buildCapacityPool(rec, "one").Allocatable; got != want {
		t.Fatalf("allocatable text = %q, want %q", got, want)
	}

	insufficient := capacityFixture(analyzer.NodeOptimizationClassificationInsufficientEvidence, "system")
	insufficient.CapacityObservation = &analyzer.NodeOptimizationCapacityObservation{NodeAllocatable: analyzer.NodeOptimizationNodeAllocatable{
		Known: true, CPUMilli: analyzer.NodeOptimizationAllocatableRange{Min: 3500, Max: 3860},
		MemoryBytes: analyzer.NodeOptimizationAllocatableRange{Min: 15606844 * ki, Max: 15611072 * ki}}}
	if got := buildCapacityPool(insufficient, "one").Allocatable; !strings.Contains(got, "CPU 3.5 cores to 3.9 cores; memory") || !strings.Contains(got, "(4.13 MiB apart)") || strings.Contains(got, "Pod slots") {
		t.Fatalf("observation allocatable text = %q", got)
	}

	srv, _ := reviewServer(t, "one")
	publishCapacity(srv, "one", rec)
	if page := capacityPageHTML(srv, "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID)); !strings.Contains(page, `<p class="capacity-note">`+want+`</p>`) {
		t.Fatal("pool detail does not disclose the allocatable difference")
	}
	uniform := capacityFixture(analyzer.NodeOptimizationClassificationFeasible, "user")
	uniform.NodeAllocatable = analyzer.NodeOptimizationNodeAllocatable{Known: true, CPUMilli: varying.CPUMilli, MemoryBytes: analyzer.NodeOptimizationAllocatableRange{Min: 1, Max: 1}}
	if got := buildCapacityPool(uniform, "one").Allocatable; got != "" {
		t.Fatalf("uniform pool discloses %q", got)
	}
}
