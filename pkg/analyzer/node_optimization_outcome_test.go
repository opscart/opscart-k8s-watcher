package analyzer

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
)

// runOutcomeTestPipeline runs the production pipeline over synthetic Nodes
// and returns every recommendation, in contract order.
func runOutcomeTestPipeline(t *testing.T, specs []capacityTestNode, pods []corev1.Pod, snapshot NodeOptimizationSnapshotMetadata) []NodeOptimizationRecommendation {
	t.Helper()
	nodes := make([]corev1.Node, 0, len(specs))
	infos := make([]models.NodeInfo, 0, len(specs))
	for _, spec := range specs {
		node := spec.node()
		nodes = append(nodes, node)
		infos = append(infos, NodeInfoFromNode(node))
	}
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		infos, pods, BuildNodeOptimizationSchedulingEvidence(infos, nodes), BuildNodeOptimizationStorageEvidence(nil, nil),
	)
	summary.Snapshot = snapshot
	return BuildNodeOptimizationRecommendations(summary, pods)
}

type wantCandidate struct {
	classification NodeOptimizationClassification
	proof          NodeOptimizationProofKind
	notEvaluated   NodeOptimizationNotEvaluatedReason
}

func assertCandidateOutcomes(t *testing.T, got []NodeOptimizationCandidateOutcome, want map[string]wantCandidate) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("candidate outcomes = %#v, want %d entries", got, len(want))
	}
	for i, outcome := range got {
		if i > 0 && got[i-1].Node >= outcome.Node {
			t.Fatalf("candidate outcomes not in node order: %#v", got)
		}
		expected, ok := want[outcome.Node]
		if !ok {
			t.Fatalf("unexpected candidate %s", outcome.Node)
		}
		evaluated := expected.notEvaluated == ""
		if outcome.Classification != expected.classification || outcome.ProofKind != expected.proof ||
			outcome.NotEvaluatedReason != expected.notEvaluated || outcome.Evaluated != evaluated {
			t.Fatalf("candidate %s = %#v, want %+v", outcome.Node, outcome, expected)
		}
	}
}

func checkOutcomes(results []NodeOptimizationCheckResult) map[NodeOptimizationVerifiedCheck]NodeOptimizationCheckOutcome {
	outcomes := make(map[NodeOptimizationVerifiedCheck]NodeOptimizationCheckOutcome, len(results))
	for _, result := range results {
		outcomes[result.Check] = result.Outcome
	}
	return outcomes
}

func TestNodeOptimizationCandidateOutcomes(t *testing.T) {
	t.Run("first candidate feasible stops the search", func(t *testing.T) {
		pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{
			"n-0": {classification: NodeOptimizationClassificationFeasible, proof: NodeOptimizationProofAssignment},
			"n-1": {classification: NodeOptimizationClassificationNotEvaluated, notEvaluated: NodeOptimizationNotEvaluatedFeasibleFound},
			"n-2": {classification: NodeOptimizationClassificationNotEvaluated, notEvaluated: NodeOptimizationNotEvaluatedFeasibleFound},
		})
		if got.Classification != NodeOptimizationClassificationFeasible || got.ProofKind != NodeOptimizationProofAssignment ||
			got.ProofScope != NodeOptimizationProofScopeCandidate || got.EvaluatedCandidateCount != 1 || got.TotalCandidateCount != 3 || got.BudgetExhausted {
			t.Fatalf("recommendation = %s/%s/%s evaluated %d of %d, want feasible assignment after 1 of 3",
				got.Classification, got.ProofKind, got.ProofScope, got.EvaluatedCandidateCount, got.TotalCandidateCount)
		}
		for _, outcome := range got.CandidateOutcomes {
			if !outcome.SchedulingStateKnown || outcome.Readiness != corev1.ConditionTrue || outcome.Unschedulable {
				t.Fatalf("candidate %s state = %#v, want known Ready schedulable", outcome.Node, outcome)
			}
		}
	})

	// REL-1A C14: n-1 is NotReady without a taint. Removing n-0 is proven
	// infeasible; removing n-1 is feasible but is not a healthy-node
	// consolidation, which the disclosure states.
	t.Run("later unavailable candidate feasible", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[1].readiness = corev1.ConditionFalse
		pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 3000, capacityTestGiB), capacityTestPod("a", "w1", "n-2", 3000, capacityTestGiB)}
		_, got := runCapacityTestPipeline(t, specs, pods)
		assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{
			"n-0": {classification: NodeOptimizationClassificationBlocked, proof: NodeOptimizationProofAggregateCPU},
			"n-1": {classification: NodeOptimizationClassificationFeasible, proof: NodeOptimizationProofAssignment},
			"n-2": {classification: NodeOptimizationClassificationNotEvaluated, notEvaluated: NodeOptimizationNotEvaluatedFeasibleFound},
		})
		if got.CandidateRemovedNode != "n-1" || got.Classification != NodeOptimizationClassificationFeasible || got.EvaluatedCandidateCount != 2 {
			t.Fatalf("removed=%s classification=%s evaluated=%d, want feasible n-1 after 2", got.CandidateRemovedNode, got.Classification, got.EvaluatedCandidateCount)
		}
		disclosure := got.Disclosure
		if !disclosure.CandidateStateKnown || !disclosure.CandidateUnavailable || disclosure.CandidateReadiness != corev1.ConditionFalse {
			t.Fatalf("disclosure = %#v, want known unavailable Ready=False candidate", disclosure)
		}
		if !strings.Contains(strings.Join(got.Caveats, "\n"), "removal candidate n-1 already does not accept new Pods (Ready=False); removing it is not a healthy-node consolidation") {
			t.Fatalf("caveats = %#v, want unavailable-candidate disclosure", got.Caveats)
		}
		if got.CandidateOutcomes[1].Readiness != corev1.ConditionFalse {
			t.Fatalf("n-1 outcome readiness = %q, want False", got.CandidateOutcomes[1].Readiness)
		}
	})

	t.Run("every candidate proven blocked", func(t *testing.T) {
		specs := capacityTestNodes(3)
		for i := range specs {
			specs[i].pods = "3"
		}
		var pods []corev1.Pod
		for i, node := range []string{"n-0", "n-0", "n-0", "n-1", "n-1", "n-2", "n-2"} {
			pods = append(pods, capacityTestPod("a", fmt.Sprintf("tiny-%d", i), node, 10, 1<<20))
		}
		_, got := runCapacityTestPipeline(t, specs, pods)
		blocked := wantCandidate{classification: NodeOptimizationClassificationBlocked, proof: NodeOptimizationProofAggregatePodSlots}
		assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{"n-0": blocked, "n-1": blocked, "n-2": blocked})
		if got.Classification != NodeOptimizationClassificationBlocked || got.ProofKind != NodeOptimizationProofAggregatePodSlots ||
			got.ProofScope != NodeOptimizationProofScopeAllCandidates || got.EvaluatedCandidateCount != 3 {
			t.Fatalf("recommendation = %s/%s/%s after %d, want blocked pod-slot proof over all candidates", got.Classification, got.ProofKind, got.ProofScope, got.EvaluatedCandidateCount)
		}
		want := []NodeOptimizationShortfall{{Resource: "pods", Requested: 7, Available: 6, Amount: 1}}
		if len(got.Blockers) != 1 || !reflect.DeepEqual(got.Blockers[0].Shortfalls, want) {
			t.Fatalf("blockers = %#v, want exact pod-slot shortfall %#v", got.Blockers, want)
		}
	})

	// REL-1A S13: the Pod on n-0 may go nowhere, a proof for removing n-0
	// only; removing n-1 leaves it in place and is unproven.
	t.Run("mixed blocked and inconclusive candidates", func(t *testing.T) {
		specs := capacityTestNodes(2)
		for i := range specs {
			specs[i].taints = []corev1.Taint{{Key: "dedicated", Value: "db", Effect: corev1.TaintEffectNoSchedule}}
		}
		_, got := runCapacityTestPipeline(t, specs, []corev1.Pod{capacityTestPod("a", "w0", "n-0", 100, capacityTestGiB)})
		assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{
			"n-0": {classification: NodeOptimizationClassificationBlocked, proof: NodeOptimizationProofNoEligibleDestination},
			"n-1": {classification: NodeOptimizationClassificationInconclusive},
		})
		if got.Classification != NodeOptimizationClassificationInconclusive || got.ProofKind != "" || got.ProofScope != "" {
			t.Fatalf("recommendation = %s/%q/%q, want inconclusive without a pool proof", got.Classification, got.ProofKind, got.ProofScope)
		}
		if got.CandidateOutcomes[1].ReasonCode != "no_eligible_destination" || got.CandidateOutcomes[1].Pod != "a/w0" {
			t.Fatalf("n-1 outcome = %#v, want diagnostic no_eligible_destination for a/w0", got.CandidateOutcomes[1])
		}
	})

	t.Run("pool skipped for evidence lists unevaluated candidates", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[1].pods = "-"
		scenario, got := runCapacityTestPipeline(t, specs, []corev1.Pod{capacityTestPod("a", "w0", "n-0", 100, capacityTestGiB)})
		if scenario != nil || got.Classification != NodeOptimizationClassificationInsufficientEvidence || got.TotalCandidateCount != 3 || got.EvaluatedCandidateCount != 0 {
			t.Fatalf("recommendation = %s evaluated %d of %d, want insufficient evidence with 3 unevaluated", got.Classification, got.EvaluatedCandidateCount, got.TotalCandidateCount)
		}
		unevaluated := wantCandidate{classification: NodeOptimizationClassificationNotEvaluated, notEvaluated: NodeOptimizationNotEvaluatedInsufficientEvidence}
		assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{"n-0": unevaluated, "n-1": unevaluated, "n-2": unevaluated})
		if len(got.VerifiedChecks) != 0 || checkOutcomes(got.CheckResults)[NodeOptimizationCheckSupportedSemantics] != NodeOptimizationCheckInsufficientEvidence {
			t.Fatalf("verified=%v results=%v, want nothing verified and insufficient evidence", got.VerifiedChecks, got.CheckResults)
		}
	})
}

func TestNodeOptimizationCandidateOutcomesBudgetExhaustedMidway(t *testing.T) {
	// Every removal from this pool fails, so all four candidates would run.
	pool := budgetTestPool("fail", 4, 31, 370)
	low, high := int64(0), unboundedPoolWork(t, pool)
	for low < high {
		mid := (low + high) / 2
		outcomes, _ := runBudgetTestPools(mid, pool)
		if outcomes[0].work.CandidatesEvaluated >= 2 {
			high = mid
		} else {
			low = mid + 1
		}
	}
	outcomes, _ := runBudgetTestPools(low, pool)
	scenario := NodeOptimizationScenario{PoolKey: pool.key, EligiblePodCount: len(pool.pods)}
	finishNodeOptimizationScenario(&scenario, outcomes[0], pool)
	got := recommendationFromScenario(scenario, nil, nil, completeNodeOptimizationPoolRecommendationEvidence(), NodeOptimizationRecommendationEvidence{}, false)

	inconclusive := wantCandidate{classification: NodeOptimizationClassificationInconclusive}
	stopped := wantCandidate{classification: NodeOptimizationClassificationNotEvaluated, notEvaluated: NodeOptimizationNotEvaluatedBudgetExhausted}
	assertCandidateOutcomes(t, got.CandidateOutcomes, map[string]wantCandidate{
		"fail-n00": inconclusive, "fail-n01": inconclusive, "fail-n02": stopped, "fail-n03": stopped,
	})
	if got.Status != NodeOptimizationRecommendationPartial || got.Classification != NodeOptimizationClassificationInconclusive ||
		!got.BudgetExhausted || got.EvaluatedCandidateCount != 2 || got.TotalCandidateCount != 4 || got.PodSlotHeadroom != nil {
		t.Fatalf("recommendation = %s/%s exhausted=%v evaluated %d of %d headroom=%v, want inconclusive after 2 of 4 without capacity claims",
			got.Status, got.Classification, got.BudgetExhausted, got.EvaluatedCandidateCount, got.TotalCandidateCount, got.PodSlotHeadroom)
	}
	if len(got.VerifiedChecks) != 0 || len(got.Assignments) != 0 {
		t.Fatalf("verified=%v assignments=%d, want no verified checks or assignments after budget exhaustion", got.VerifiedChecks, len(got.Assignments))
	}
}

func TestNodeOptimizationPoolCoverage(t *testing.T) {
	t.Run("single-node pool reports no applicable candidate", func(t *testing.T) {
		got := runOutcomeTestPipeline(t, capacityTestNodes(1), nil, NodeOptimizationSnapshotMetadata{})
		if len(got) != 1 || got[0].Status != NodeOptimizationRecommendationObservation ||
			got[0].Classification != NodeOptimizationClassificationNoApplicableCandidate || got[0].PoolKey.PoolName != "p" ||
			got[0].PoolID == "" || got[0].CurrentNodeCount != 1 || len(got[0].CandidateOutcomes) != 0 || len(got[0].VerifiedChecks) != 0 {
			t.Fatalf("recommendations = %#v, want one per-pool no-applicable-candidate result", got)
		}
	})

	t.Run("pools sharing a display name stay distinct", func(t *testing.T) {
		specs := capacityTestNodes(4)
		for i := 2; i < 4; i++ {
			specs[i].labels = map[string]string{"node.kubernetes.io/instance-type": "shape-8c16g"}
		}
		pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 100, capacityTestGiB), capacityTestPod("a", "w1", "n-2", 100, capacityTestGiB)}
		got := runOutcomeTestPipeline(t, specs, pods, NodeOptimizationSnapshotMetadata{})
		if len(got) != 2 || got[0].PoolKey.PoolName != "p" || got[1].PoolKey.PoolName != "p" {
			t.Fatalf("recommendations = %#v, want two pools named p", got)
		}
		if got[0].PoolID == got[1].PoolID || got[0].PoolID != NodeOptimizationPoolID(got[0].PoolKey) {
			t.Fatalf("pool IDs = %q / %q, want distinct stable identities", got[0].PoolID, got[1].PoolID)
		}
		for _, rec := range got {
			for _, outcome := range rec.CandidateOutcomes {
				if (rec.PoolKey.InstanceType == "shape-4c8g") != (outcome.Node == "n-0" || outcome.Node == "n-1") {
					t.Fatalf("pool %s lists candidate %s from the other pool", rec.PoolID, outcome.Node)
				}
			}
		}
	})

	t.Run("pool ID escapes its separator", func(t *testing.T) {
		a := NodeOptimizationPoolID(CostPoolKey{PoolName: "a:b", Region: "c"})
		b := NodeOptimizationPoolID(CostPoolKey{PoolName: "a", InstanceType: "b:c"})
		if a == b {
			t.Fatalf("distinct keys share pool ID %q", a)
		}
	})
}

func TestNodeOptimizationStaticPodDisclosure(t *testing.T) {
	// REL-1A W06: removing n-1 is feasible and its static Pod stops with it.
	pods := []corev1.Pod{
		capacityTestPod("a", "app", "n-0", 3000, capacityTestGiB),
		staticTestPod("static-n-1", "n-1", 2000),
		staticTestPod("static-n-2", "n-2", 2000),
	}
	_, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
	if got.Classification != NodeOptimizationClassificationFeasible || got.CandidateRemovedNode != "n-1" {
		t.Fatalf("recommendation = %s removing %s, want feasible removal of n-1", got.Classification, got.CandidateRemovedNode)
	}
	if !reflect.DeepEqual(got.Disclosure.StaticPods, []string{"kube-system/static-n-1"}) || got.Disclosure.CandidateUnavailable {
		t.Fatalf("disclosure = %#v, want the candidate's static Pod on an available node", got.Disclosure)
	}
	if !strings.Contains(strings.Join(got.Caveats, "\n"), "1 static Pod(s) on removal candidate n-1 are not rescheduled and stop when the node is removed: kube-system/static-n-1") {
		t.Fatalf("caveats = %#v, want static Pod disclosure", got.Caveats)
	}
	overhead := got.FixedOverhead
	if !overhead.Known || overhead.StaticPodCount != 1 || overhead.StaticCPUMilli != 2000 || overhead.TotalCPUMilli != 2000 || overhead.TotalPodSlots != 1 {
		t.Fatalf("fixed overhead = %#v, want n-2's static Pod only", overhead)
	}
	if checkOutcomes(got.CheckResults)[NodeOptimizationCheckStaticPods] != NodeOptimizationCheckPassed {
		t.Fatalf("check results = %#v, want static Pod handling passed", got.CheckResults)
	}
	for _, assignment := range got.Assignments {
		if strings.HasPrefix(assignment.PodName, "static-") {
			t.Fatalf("static Pod %s has an assignment", assignment.PodName)
		}
	}
}

func TestNodeOptimizationSimulationModelMetadata(t *testing.T) {
	snapshot := NodeOptimizationSnapshotMetadata{
		ClusterID:       "cluster-a",
		Generation:      42,
		PublishedAt:     time.Date(2026, 12, 18, 10, 0, 5, 0, time.UTC),
		NodesObservedAt: time.Date(2026, 12, 18, 10, 0, 1, 0, time.UTC),
		PodsObservedAt:  time.Date(2026, 12, 18, 10, 0, 4, 0, time.UTC),
	}
	pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}
	for _, specs := range [][]capacityTestNode{capacityTestNodes(3), capacityTestNodes(1)} {
		got := runOutcomeTestPipeline(t, specs, pods, snapshot)
		want := NodeOptimizationSimulationModel{
			Algorithm:                      NodeOptimizationAlgorithm,
			AlgorithmVersion:               NodeOptimizationAlgorithmVersion,
			Mode:                           NodeOptimizationModeFullPoolConsolidation,
			RedistributesRetainedWorkloads: true,
			PredictsDrain:                  false,
			Snapshot:                       snapshot,
		}
		if len(got) != 1 || !reflect.DeepEqual(got[0].Model, want) {
			t.Fatalf("model = %#v, want %#v", got[0].Model, want)
		}
	}
	if got := runOutcomeTestPipeline(t, capacityTestNodes(3), pods, NodeOptimizationSnapshotMetadata{}); !got[0].Model.Snapshot.PublishedAt.IsZero() || got[0].Model.Snapshot.Generation != 0 {
		t.Fatalf("snapshot = %#v, want unknown metadata left zero", got[0].Model.Snapshot)
	}
}

func TestNodeOptimizationProofShortfalls(t *testing.T) {
	t.Run("aggregate CPU", func(t *testing.T) {
		pods := []corev1.Pod{
			capacityTestPod("a", "w0", "n-0", 3000, capacityTestGiB),
			capacityTestPod("a", "w1", "n-1", 3000, capacityTestGiB),
			capacityTestPod("a", "w2", "n-2", 2001, capacityTestGiB),
		}
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		want := []NodeOptimizationShortfall{{Resource: "cpu_milli", Requested: 8001, Available: 8000, Amount: 1}}
		if got.Classification != NodeOptimizationClassificationBlocked || got.ProofKind != NodeOptimizationProofAggregateCPU ||
			len(got.Blockers) != 1 || !reflect.DeepEqual(got.Blockers[0].Shortfalls, want) {
			t.Fatalf("recommendation = %s/%s blockers %#v, want CPU shortfall of 1m", got.Classification, got.ProofKind, got.Blockers)
		}
		results := checkOutcomes(got.CheckResults)
		if results[NodeOptimizationCheckCPUCapacity] != NodeOptimizationCheckBlocked || results[NodeOptimizationCheckMemoryCapacity] != NodeOptimizationCheckNotEvaluated ||
			results[NodeOptimizationCheckSupportedSemantics] != NodeOptimizationCheckPassed || len(got.VerifiedChecks) != 0 {
			t.Fatalf("checks = %#v verified %v, want CPU blocked, others not evaluated, nothing verified", got.CheckResults, got.VerifiedChecks)
		}
	})

	t.Run("Pod larger than any node", func(t *testing.T) {
		_, got := runCapacityTestPipeline(t, capacityTestNodes(2), []corev1.Pod{capacityTestPod("a", "big", "n-0", 4500, capacityTestGiB)})
		want := []NodeOptimizationShortfall{{Resource: "cpu_milli", Requested: 4500, Available: 4000, Amount: 500}}
		if got.ProofKind != NodeOptimizationProofPodExceedsNode || len(got.Blockers) != 1 || !reflect.DeepEqual(got.Blockers[0].Shortfalls, want) {
			t.Fatalf("recommendation = %s blockers %#v, want single-node shortfall", got.ProofKind, got.Blockers)
		}
	})

	t.Run("greedy failure stays inconclusive with its constraint blocked", func(t *testing.T) {
		pods := []corev1.Pod{
			proofTestPod("p02", 1, "n-2", 400, 384*proofTestMi, proofAffinity(corev1.LabelHostname, 0)),
			proofTestPod("p03", 0, "n-0", 200, 128*proofTestMi),
		}
		_, got := runCapacityTestPipeline(t, proofTestNodes(1000, 640*proofTestMi, [2]string{"zone-3", "g1"}, [2]string{"zone-3", ""}, [2]string{"zone-2", ""}, [2]string{"zone-3", "g1,g2"}), pods)
		results := checkOutcomes(got.CheckResults)
		if got.Classification != NodeOptimizationClassificationInconclusive || got.ProofKind != "" ||
			results[NodeOptimizationCheckRequiredPodAffinity] != NodeOptimizationCheckBlocked || results[NodeOptimizationCheckCPUCapacity] != NodeOptimizationCheckNotEvaluated {
			t.Fatalf("recommendation = %s/%q checks %#v, want inconclusive with affinity blocked", got.Classification, got.ProofKind, got.CheckResults)
		}
	})
}

func TestNodeOptimizationVerifiedChecksOnlyListPassedChecks(t *testing.T) {
	t.Run("feasible passes every applicable check", func(t *testing.T) {
		pods := append([]corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)},
			controllerDaemonSetPod("kube-proxy", "n-0", 100), controllerDaemonSetPod("kube-proxy", "n-1", 100), controllerDaemonSetPod("kube-proxy", "n-2", 100))
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		for _, result := range got.CheckResults {
			if result.Outcome != NodeOptimizationCheckPassed {
				t.Fatalf("check %s = %s, want passed for a feasible result", result.Check, result.Outcome)
			}
		}
		if len(got.VerifiedChecks) != len(got.CheckResults)-1 {
			t.Fatalf("verified %v vs results %v, want every passed check but the semantics check", got.VerifiedChecks, got.CheckResults)
		}
		for _, check := range []NodeOptimizationVerifiedCheck{NodeOptimizationCheckAllocatablePodLimits, NodeOptimizationCheckNodeReadiness, NodeOptimizationCheckUsableCapacity, NodeOptimizationCheckDaemonSetOverhead} {
			if checkOutcomes(got.CheckResults)[check] != NodeOptimizationCheckPassed {
				t.Fatalf("check %s missing from %#v", check, got.CheckResults)
			}
		}
	})

	t.Run("unsupported semantics are reported as unsupported", func(t *testing.T) {
		pod := capacityTestPod("a", "w0", "n-0", 100, capacityTestGiB)
		pod.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
				MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"n-1"}}},
			}}},
		}}
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), []corev1.Pod{pod})
		if got.Classification != NodeOptimizationClassificationInsufficientEvidence ||
			checkOutcomes(got.CheckResults)[NodeOptimizationCheckSupportedSemantics] != NodeOptimizationCheckUnsupported || len(got.VerifiedChecks) != 0 {
			t.Fatalf("recommendation = %s checks %#v verified %v, want unsupported semantics", got.Classification, got.CheckResults, got.VerifiedChecks)
		}
	})
}

func TestNodeOptimizationHeadroomReconciliation(t *testing.T) {
	// One DaemonSet (500m, 1 slot per node), a static Pod on n-2 and a
	// cordoned n-1: removing n-0 leaves only n-2 usable.
	specs := capacityTestNodes(3)
	specs[1].unschedulable = true
	pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB), staticTestPod("static-n-2", "n-2", 700)}
	for _, node := range []string{"n-0", "n-1", "n-2"} {
		pods = append(pods, controllerDaemonSetPod("agent", node, 500))
	}
	_, got := runCapacityTestPipeline(t, specs, pods)
	if got.Classification != NodeOptimizationClassificationFeasible || got.CandidateRemovedNode != "n-0" {
		t.Fatalf("recommendation = %s removing %s, blockers %#v, want feasible n-0", got.Classification, got.CandidateRemovedNode, got.Blockers)
	}
	// Usable n-2: 4000 - 500 DaemonSet - 700 static = 2800m; 110 - 1 - 1 = 108 slots.
	if got.UsableCandidateNodeCount != 1 || got.RetainedCPUCapacityMilli != 2800 || got.RetainedPodCapacity != 108 {
		t.Fatalf("usable=%d CPU=%d slots=%d, want 1/2800/108", got.UsableCandidateNodeCount, got.RetainedCPUCapacityMilli, got.RetainedPodCapacity)
	}
	if got.RetainedCPUCapacityMilli-got.AggregateCPURequestedMilli != got.CPUHeadroomMilli ||
		got.RetainedMemoryCapacityBytes-got.AggregateMemoryRequestedBytes != got.MemoryHeadroomBytes ||
		got.PodSlotHeadroom == nil || got.RetainedPodCapacity-got.PodSlotsRequested != *got.PodSlotHeadroom || got.PodSlotsRequested != 1 {
		t.Fatalf("headroom CPU=%d mem=%d slots=%v requested=%d do not reconcile", got.CPUHeadroomMilli, got.MemoryHeadroomBytes, got.PodSlotHeadroom, got.PodSlotsRequested)
	}
	want := NodeOptimizationFixedOverhead{
		Known: true, DaemonSetCount: 1, DaemonSetCPUPerNodeMilli: 500, DaemonSetMemoryPerNodeBytes: 64 << 20,
		DaemonSetCPUMilli: 1000, DaemonSetMemoryBytes: 128 << 20, DaemonSetPodSlots: 2,
		StaticPodCount: 1, StaticCPUMilli: 700, StaticMemoryBytes: capacityTestGiB,
		TotalCPUMilli: 1700, TotalMemoryBytes: 128<<20 + capacityTestGiB, TotalPodSlots: 3,
	}
	if got.FixedOverhead != want {
		t.Fatalf("fixed overhead = %#v, want %#v", got.FixedOverhead, want)
	}
	if !reflect.DeepEqual(got.Disclosure.UnavailableRetainedNodes, []string{"n-1"}) || got.Disclosure.RetainedNodesWithoutEligibleWorkload != 0 {
		t.Fatalf("disclosure = %#v, want cordoned n-1 excluded", got.Disclosure)
	}
	if !strings.Contains(strings.Join(got.Caveats, "\n"), "1 retained node(s) not accepting new Pods were excluded from usable capacity: n-1") {
		t.Fatalf("caveats = %#v, want excluded-node disclosure", got.Caveats)
	}
}

func TestNodeOptimizationContractDeterminismAndImmutability(t *testing.T) {
	specs := capacityTestNodes(4)
	specs[2].readiness = corev1.ConditionUnknown
	pods := []corev1.Pod{
		capacityTestPod("a", "w0", "n-0", 1500, capacityTestGiB),
		capacityTestPod("a", "w1", "n-1", 1500, capacityTestGiB),
		staticTestPod("static-n-3", "n-3", 300),
	}
	before := make([]corev1.Pod, len(pods))
	for i := range pods {
		before[i] = *pods[i].DeepCopy()
	}
	first := runOutcomeTestPipeline(t, specs, pods, NodeOptimizationSnapshotMetadata{Generation: 7})
	for i := 0; i < 5; i++ {
		if again := runOutcomeTestPipeline(t, specs, pods, NodeOptimizationSnapshotMetadata{Generation: 7}); !reflect.DeepEqual(first, again) {
			t.Fatalf("run %d differs from the first", i)
		}
	}
	if !reflect.DeepEqual(pods, before) {
		t.Fatalf("input Pods were modified")
	}
}

func TestNodeOptimizationContractRetainedMemoryIsLinear(t *testing.T) {
	// Candidate outcomes must hold no per-candidate collections, or retained
	// memory would grow with nodes x candidates.
	outcomeType := reflect.TypeOf(NodeOptimizationCandidateOutcome{})
	for i := 0; i < outcomeType.NumField(); i++ {
		switch outcomeType.Field(i).Type.Kind() {
		case reflect.Slice, reflect.Map, reflect.Pointer, reflect.Struct:
			t.Fatalf("candidate outcome field %s is a %s", outcomeType.Field(i).Name, outcomeType.Field(i).Type.Kind())
		}
	}

	const nodes = 120
	var pods []corev1.Pod
	for i := 0; i < nodes; i++ {
		pods = append(pods, capacityTestPod("a", fmt.Sprintf("w%03d", i), fmt.Sprintf("n-%d", i), 3990, capacityTestGiB))
	}
	scenario, got := runCapacityTestPipeline(t, capacityTestNodes(nodes), pods)
	if got.Classification != NodeOptimizationClassificationBlocked || len(got.CandidateOutcomes) != nodes || got.EvaluatedCandidateCount != nodes {
		t.Fatalf("recommendation = %s with %d outcomes after %d, want %d blocked candidates", got.Classification, len(got.CandidateOutcomes), got.EvaluatedCandidateCount, nodes)
	}
	if len(scenario.Simulation.Placements) != 0 || len(got.Assignments) != 0 || len(scenario.CandidateNodeNames) != nodes-1 {
		t.Fatalf("scenario retains %d placements and %d candidate names, want only the selected candidate's retained-node list", len(scenario.Simulation.Placements), len(scenario.CandidateNodeNames))
	}
}
