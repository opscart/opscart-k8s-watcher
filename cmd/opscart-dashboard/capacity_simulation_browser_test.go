package main

import (
	"fmt"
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
		if c == analyzer.NodeOptimizationClassificationInsufficientEvidence {
			capacityBrowserInsufficientEvidence(&rec)
			rec.CapacityObservation.NodeAllocatable = analyzer.NodeOptimizationNodeAllocatable{Known: true,
				CPUMilli:    analyzer.NodeOptimizationAllocatableRange{Min: 47420, Max: 47420},
				MemoryBytes: analyzer.NodeOptimizationAllocatableRange{Min: 195444636 << 10, Max: 195444644 << 10}}
			rec.CheckResults = []analyzer.NodeOptimizationCheckResult{
				{Check: analyzer.NodeOptimizationCheckCPUCapacity, Outcome: analyzer.NodeOptimizationCheckInsufficientEvidence},
				{Check: analyzer.NodeOptimizationCheckSupportedSemantics, Outcome: analyzer.NodeOptimizationCheckUnsupported},
			}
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

// capacityBrowserInsufficientEvidence gives the insufficient-evidence pool
// grouped storage and scheduling constraints and a resource-only capacity
// observation, with long identifiers that must wrap on narrow screens.
func capacityBrowserInsufficientEvidence(rec *analyzer.NodeOptimizationRecommendation) {
	rec.Blockers = []analyzer.NodeOptimizationRecommendationReason{
		{Code: "pvc_storage_mobility_unproven", Message: "pool data skipped because 42 Pods use storage constraints (pvc_storage_mobility_unproven)"},
		{Code: "unsupported_hard_scheduling_constraint", Message: "pool data skipped because 3 Pods use scheduling constraints (unsupported_hard_scheduling_constraint)"},
	}
	examples := make([]analyzer.NodeOptimizationConstraintExample, 0, 5)
	for i := 0; i < 5; i++ {
		examples = append(examples, analyzer.NodeOptimizationConstraintExample{Pod: fmt.Sprintf("analytics-platform-team/ingestion-worker-statefulset-%d", i), Claim: fmt.Sprintf("analytics-platform-team/ingestion-worker-scratch-volume-claim-%d", i), Volume: fmt.Sprintf("pvc-0f0e0d0c-0b0a-4909-8807-06050403020%d", i)})
	}
	rec.Constraints = analyzer.NodeOptimizationConstraintEvidence{
		AffectedPodCount: 45, ClaimCount: 42, VolumeCount: 42, Truncated: true,
		Groups: []analyzer.NodeOptimizationConstraintGroup{
			{Category: analyzer.NodeOptimizationConstraintStorage, Code: "pv_source_unsupported", BlockerCode: "pvc_storage_mobility_unproven",
				Constraint:    "PersistentVolume uses a CSI driver whose attachment limits and driver-specific scheduling constraints are not modeled",
				StorageSource: "csi:disk.csi.azure.com", AccessMode: "ReadWriteOnce", PodCount: 42, ClaimCount: 42, VolumeCount: 42,
				Examples: examples, OmittedExampleCount: 37, Truncated: true},
			{Category: analyzer.NodeOptimizationConstraintScheduling, Code: "scheduling_constraint_unsupported", BlockerCode: "unsupported_hard_scheduling_constraint",
				Constraint: "Pod uses a custom scheduler", PodCount: 3, Examples: []analyzer.NodeOptimizationConstraintExample{{Pod: "batch/report-0"}}, OmittedExampleCount: 2, Truncated: true},
		},
	}
	rec.CapacityObservation = &analyzer.NodeOptimizationCapacityObservation{
		NodeCount: 3, AvailableNodeCount: 3, WorkloadPodCount: 60,
		CPU:           analyzer.NodeOptimizationCapacityMetric{Known: true, Requested: 9500, Usable: 22200},
		Memory:        analyzer.NodeOptimizationCapacityMetric{Known: true, Requested: 40 << 30, Usable: 90 << 30},
		PodSlots:      analyzer.NodeOptimizationCapacityMetric{OmittedReason: "allocatable Pod count is unknown for at least one node"},
		FixedOverhead: analyzer.NodeOptimizationObservedOverhead{Known: true, DaemonSetPodCount: 18, DaemonSetCPUMilli: 1800, DaemonSetMemBytes: 3 << 30},
		Candidates: []analyzer.NodeOptimizationCapacityCandidate{
			{RemovedNode: "node-a", RetainedCPUMilli: 14800, RemainingCPUMilli: 5300, RetainedMemoryBytes: 60 << 30, RemainingMemoryBytes: 20 << 30},
			{RemovedNode: "node-b", RetainedCPUMilli: 14800, RemainingCPUMilli: 5300, RetainedMemoryBytes: 60 << 30, RemainingMemoryBytes: 20 << 30},
			{RemovedNode: "node-c", RetainedCPUMilli: 14800, RemainingCPUMilli: 5300, RetainedMemoryBytes: 60 << 30, RemainingMemoryBytes: 20 << 30},
		},
	}
}
