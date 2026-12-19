package analyzer

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

const unlimitedTestWork = int64(1) << 50

func budgetTestPool(name string, nodeCount, podCount int, cpuMilli int64) nodeOptimizationPoolSimulation {
	pool := nodeOptimizationPoolSimulation{
		key:            CostPoolKey{PoolName: name},
		nodeCapacities: make(map[string]nodeOptimizationNodeCapacity, nodeCount),
	}
	for i := 0; i < nodeCount; i++ {
		node := fmt.Sprintf("%s-n%02d", name, i)
		pool.nodeNames = append(pool.nodeNames, node)
		pool.nodeCapacities[node] = nodeOptimizationNodeCapacity{cpuMilli: 4000, memBytes: 8 << 30, pods: 110}
	}
	for i := 0; i < podCount; i++ {
		pool.pods = append(pool.pods, NodeOptimizationPodInput{
			Namespace:          "apps",
			Name:               fmt.Sprintf("%s-p%03d", name, i),
			CPURequestMilli:    cpuMilli,
			MemoryRequestBytes: 64 << 20,
		})
	}
	return pool
}

func runBudgetTestPools(limit int64, pools ...nodeOptimizationPoolSimulation) ([]nodeOptimizationPoolOutcome, *nodeOptimizationWorkBudget) {
	budget := newNodeOptimizationWorkBudget(limit)
	return simulateNodeOptimizationPools(pools, budget), budget
}

func unboundedPoolWork(t *testing.T, pool nodeOptimizationPoolSimulation) int64 {
	t.Helper()
	outcomes, _ := runBudgetTestPools(unlimitedTestWork, pool)
	if outcomes[0].work.BudgetExceeded {
		t.Fatalf("unbounded run of %s exceeded its budget", pool.key.PoolName)
	}
	return outcomes[0].work.WorkUnits
}

func assertBudgetExceededOutcome(t *testing.T, outcome nodeOptimizationPoolOutcome, evaluated int) {
	t.Helper()
	result := outcome.result
	if result.Status != NodeOptimizationBudgetExceeded || result.PlacementFound || len(result.Placements) != 0 || result.PlacedPodCount != 0 {
		t.Fatalf("result = %#v, want budget-exceeded without placements", result)
	}
	if len(result.Blockers) != 1 || result.Blockers[0].Reason != NodeOptimizationBudgetExceededReason {
		t.Fatalf("blockers = %#v, want one %s blocker", result.Blockers, NodeOptimizationBudgetExceededReason)
	}
	if !outcome.work.BudgetExceeded || outcome.work.CandidatesEvaluated != evaluated {
		t.Fatalf("work = %#v, want budget exceeded after %d evaluated candidates", outcome.work, evaluated)
	}
	if outcome.removedNodeName == "" || len(outcome.candidateNodeNames) != outcome.work.CandidateCount-1 {
		t.Fatalf("outcome = %q %v, want the first candidate identity reported", outcome.removedNodeName, outcome.candidateNodeNames)
	}
}

func TestNodeOptimizationBudgetBoundary(t *testing.T) {
	pool := budgetTestPool("fit", 4, 20, 300)
	cost := unboundedPoolWork(t, pool)
	unbounded, _ := runBudgetTestPools(unlimitedTestWork, pool)

	t.Run("exact budget completes with the unbounded result", func(t *testing.T) {
		outcomes, budget := runBudgetTestPools(cost, pool)
		if !reflect.DeepEqual(outcomes[0].result, unbounded[0].result) || outcomes[0].removedNodeName != unbounded[0].removedNodeName {
			t.Fatalf("result with exact budget differs from unbounded result")
		}
		if budget.used != cost {
			t.Fatalf("used %d, want %d", budget.used, cost)
		}
	})

	t.Run("exhausted during placement", func(t *testing.T) {
		outcomes, _ := runBudgetTestPools(cost-1, pool)
		assertBudgetExceededOutcome(t, outcomes[0], 0)
	})

	t.Run("exhausted before placement", func(t *testing.T) {
		outcomes, budget := runBudgetTestPools(0, pool)
		assertBudgetExceededOutcome(t, outcomes[0], 0)
		if budget.used != 0 {
			t.Fatalf("used %d with a zero budget", budget.used)
		}
	})
}

func TestNodeOptimizationBudgetStopsInsideAttempt(t *testing.T) {
	pods := budgetTestPool("p", 3, 6, 300).pods
	input := NodeOptimizationInput{
		CurrentNodes:            3,
		CandidateNodes:          2,
		NodeCPUCapacityMilli:    4000,
		NodeMemoryCapacityBytes: 8 << 30,
		NodePodCapacity:         110,
		CandidateNodeNames:      []string{"p-n01", "p-n02"},
		removedNodeName:         "p-n00",
		Pods:                    pods,
	}
	// Validation plus the first Pod's checks, but not the second Pod's.
	allowance := nodeOptimizationValidationWork(input) + int64(input.CandidateNodes)
	meter := &nodeOptimizationWorkMeter{budget: newNodeOptimizationWorkBudget(allowance), allowance: allowance}
	result := simulateSameShapeNodeCount(input, meter)
	if result.Status != NodeOptimizationBudgetExceeded || len(result.Placements) != 0 || result.PlacedPodCount != 0 {
		t.Fatalf("result = %#v, want budget-exceeded with partial placements dropped", result)
	}
	if !strings.Contains(result.Blockers[0].Message, "during placement") {
		t.Fatalf("blocker = %#v, want the placement stage", result.Blockers[0])
	}
	if used, _ := meter.usage(); used != allowance {
		t.Fatalf("used %d, want %d", used, allowance)
	}
	// A refused meter stays refused, so no later check runs unbudgeted.
	if meter.charge(0) {
		t.Fatalf("exhausted meter accepted another charge")
	}
	if direct := SimulateSameShapeNodeCount(input); direct.Status != NodeOptimizationFit {
		t.Fatalf("direct simulator status = %s, want an unbounded fit", direct.Status)
	}
}

func TestNodeOptimizationBudgetBetweenRemovalCandidates(t *testing.T) {
	// 10 Pods fit per node and 31 Pods need four nodes, so every removal from
	// a four-node pool is tried and fails.
	pool := budgetTestPool("fail", 4, 31, 370)
	total := unboundedPoolWork(t, pool)

	// The smallest allowance that completes exactly one removal attempt.
	low, high := int64(0), total
	for low < high {
		mid := (low + high) / 2
		outcomes, _ := runBudgetTestPools(mid, pool)
		if outcomes[0].work.CandidatesEvaluated >= 1 {
			high = mid
		} else {
			low = mid + 1
		}
	}
	outcomes, budget := runBudgetTestPools(low, pool)
	assertBudgetExceededOutcome(t, outcomes[0], 1)
	if budget.used != low {
		t.Fatalf("used %d, want the whole first attempt (%d) and nothing of the second", budget.used, low)
	}

	unbounded, _ := runBudgetTestPools(unlimitedTestWork, pool)
	if unbounded[0].result.Status != NodeOptimizationPlacementNotFound || unbounded[0].work.CandidatesEvaluated != 4 {
		t.Fatalf("unbounded outcome = %s after %d candidates, want placement_not_found after 4",
			unbounded[0].result.Status, unbounded[0].work.CandidatesEvaluated)
	}
}

func TestNodeOptimizationBudgetAcrossPools(t *testing.T) {
	small := budgetTestPool("b-small", 3, 6, 300)
	large := budgetTestPool("a-large", 6, 40, 300)
	smallCost := unboundedPoolWork(t, small)
	largeCost := unboundedPoolWork(t, large)

	t.Run("unused share flows to later pools", func(t *testing.T) {
		outcomes, budget := runBudgetTestPools(smallCost+largeCost, large, small)
		for i, outcome := range outcomes {
			if outcome.work.BudgetExceeded || !outcome.result.PlacementFound {
				t.Fatalf("pool %d = %#v, want both pools to complete", i, outcome.work)
			}
		}
		if budget.used != smallCost+largeCost {
			t.Fatalf("used %d, want %d", budget.used, smallCost+largeCost)
		}
	})

	t.Run("expensive pool earlier in name order cannot starve a cheaper pool", func(t *testing.T) {
		limit := 2 * smallCost
		if limit >= largeCost {
			t.Fatalf("fixture: large pool (%d) must cost more than twice the small pool (%d)", largeCost, smallCost)
		}
		outcomes, _ := runBudgetTestPools(limit, large, small)
		assertBudgetExceededOutcome(t, outcomes[0], 0)
		if outcomes[1].work.BudgetExceeded || !outcomes[1].result.PlacementFound {
			t.Fatalf("small pool = %#v, want a completed fit", outcomes[1].work)
		}
	})

	t.Run("pools after exhaustion are reported, not omitted", func(t *testing.T) {
		budget := newNodeOptimizationWorkBudget(smallCost)
		budget.used = budget.limit // spent before these pools start
		outcomes := simulateNodeOptimizationPools([]nodeOptimizationPoolSimulation{large, small, budgetTestPool("c", 2, 1, 100)}, budget)
		if len(outcomes) != 3 {
			t.Fatalf("outcomes = %d, want one per pool", len(outcomes))
		}
		for _, outcome := range outcomes {
			assertBudgetExceededOutcome(t, outcome, 0)
		}
	})
}

func TestNodeOptimizationBudgetPipelineContract(t *testing.T) {
	shape := optimizationWorkloadShape{name: "fit-3pools", pools: 3, podCPU: "300m"}
	infos, nodes, pods := optimizationWorkload(shape, 12, 60)

	t.Run("zero budget gives every pool an explicit PARTIAL", func(t *testing.T) {
		summary, recommendations := runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(0))
		if len(summary.Scenarios) != 3 || summary.SimulationBudget.BudgetExceededPoolCount != 3 {
			t.Fatalf("scenarios = %d, exceeded = %d; want 3 and 3", len(summary.Scenarios), summary.SimulationBudget.BudgetExceededPoolCount)
		}
		if len(recommendations) != 3 {
			t.Fatalf("recommendations = %d, want 3", len(recommendations))
		}
		for _, recommendation := range recommendations {
			if recommendation.Status != NodeOptimizationRecommendationPartial || len(recommendation.Assignments) != 0 {
				t.Fatalf("recommendation = %s with %d assignments, want PARTIAL without assignments", recommendation.Status, len(recommendation.Assignments))
			}
			if len(recommendation.Blockers) != 1 || recommendation.Blockers[0].Code != NodeOptimizationBudgetExceededReason {
				t.Fatalf("blockers = %#v, want %s", recommendation.Blockers, NodeOptimizationBudgetExceededReason)
			}
		}
	})

	t.Run("completed pools keep their unbounded result", func(t *testing.T) {
		unbounded, _ := runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(unlimitedTestWork))
		// Enough for the first pools to run, not for all three.
		limit := unbounded.SimulationBudget.WorkUsed - 1
		bounded, recommendations := runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(limit))
		completed, exceeded := 0, 0
		for i, scenario := range bounded.Scenarios {
			if scenario.Work.BudgetExceeded {
				exceeded++
				if recommendations[i].Status != NodeOptimizationRecommendationPartial {
					t.Fatalf("exceeded pool status = %s, want PARTIAL", recommendations[i].Status)
				}
				continue
			}
			completed++
			// The allowance depends on the budget; everything else must match.
			scenario.Work.WorkAllowance = unbounded.Scenarios[i].Work.WorkAllowance
			if !reflect.DeepEqual(scenario, unbounded.Scenarios[i]) {
				t.Fatalf("completed scenario %d differs from the unbounded run", i)
			}
		}
		if completed == 0 || exceeded == 0 {
			t.Fatalf("completed = %d, exceeded = %d; want both", completed, exceeded)
		}
	})
}

func TestNodeOptimizationBudgetDeterminismAndIsolation(t *testing.T) {
	shape := optimizationWorkloadShape{name: "mixed", pools: 2, podCPU: "300m", antiEvery: 4}
	infos, nodes, pods := optimizationWorkload(shape, 8, 50)
	failInfos, failNodes, failPods := optimizationWorkload(optimizationWorkloadShape{name: "fail", pools: 1, podCPU: "370m", fail: true}, 6, 0)
	limits := []int64{0, 5_000, 20_000, nodeOptimizationDefaultWorkLimit}

	podsBefore := deepCopyPods(pods)
	nodesBefore := deepCopyNodes(nodes)
	baseline := map[int64]NodeOptimizationSnapshotSummary{}
	for _, limit := range limits {
		baseline[limit], _ = runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(limit))
	}
	if !reflect.DeepEqual(pods, podsBefore) || !reflect.DeepEqual(nodes, nodesBefore) {
		t.Fatalf("pipeline mutated its input")
	}

	t.Run("input order does not change results", func(t *testing.T) {
		shuffled := deepCopyPods(pods)
		rand.New(rand.NewSource(7)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		for _, limit := range limits {
			got, _ := runOptimizationPipeline(infos, nodes, shuffled, newNodeOptimizationWorkBudget(limit))
			if !reflect.DeepEqual(got, baseline[limit]) {
				t.Fatalf("limit %d: shuffled input changed the summary", limit)
			}
		}
	})

	t.Run("an exhausted pass does not affect the next pass or another cluster", func(t *testing.T) {
		exhausted, _ := runOptimizationPipeline(failInfos, failNodes, failPods, newNodeOptimizationWorkBudget(1_000))
		if exhausted.SimulationBudget.BudgetExceededPoolCount != 1 {
			t.Fatalf("fixture: failing cluster should exhaust a 1,000-unit budget")
		}
		for _, limit := range limits {
			got, _ := runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(limit))
			if !reflect.DeepEqual(got, baseline[limit]) {
				t.Fatalf("limit %d: result changed after another cluster's exhausted pass", limit)
			}
		}
	})

	t.Run("concurrent clusters", func(t *testing.T) {
		var wg sync.WaitGroup
		results := make([]NodeOptimizationSnapshotSummary, 8)
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if i%2 == 0 {
					results[i], _ = runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(nodeOptimizationDefaultWorkLimit))
					return
				}
				results[i], _ = runOptimizationPipeline(failInfos, failNodes, failPods, newNodeOptimizationWorkBudget(1_000))
			}(i)
		}
		wg.Wait()
		for i := 0; i < len(results); i += 2 {
			if !reflect.DeepEqual(results[i], baseline[nodeOptimizationDefaultWorkLimit]) {
				t.Fatalf("concurrent cluster %d differs from the sequential result", i)
			}
		}
	})
}

func TestNodeOptimizationBudgetExceededIsNeverBlocked(t *testing.T) {
	// Every allowance short of the full evaluation stops conservatively: no
	// partial budget yields a fit or a placement_not_found for a pool whose
	// candidates were not all evaluated.
	for _, tc := range []struct {
		pool nodeOptimizationPoolSimulation
		want NodeOptimizationStatus
	}{
		{budgetTestPool("fail", 4, 31, 370), NodeOptimizationPlacementNotFound},
		{budgetTestPool("fit", 4, 20, 370), NodeOptimizationFit},
	} {
		pool := tc.pool
		total := unboundedPoolWork(t, pool)
		complete, _ := runBudgetTestPools(unlimitedTestWork, pool)
		if complete[0].result.Status != tc.want {
			t.Fatalf("%s unbounded status %s, want %s", pool.key.PoolName, complete[0].result.Status, tc.want)
		}
		for limit := int64(0); limit < total; limit++ {
			outcomes, _ := runBudgetTestPools(limit, pool)
			if outcomes[0].result.Status != NodeOptimizationBudgetExceeded {
				t.Fatalf("%s at %d of %d units: status %s, want %s",
					pool.key.PoolName, limit, total, outcomes[0].result.Status, NodeOptimizationBudgetExceeded)
			}
		}
		outcomes, _ := runBudgetTestPools(total, pool)
		if outcomes[0].result.Status != complete[0].result.Status {
			t.Fatalf("%s at exactly %d units: status %s, want %s",
				pool.key.PoolName, total, outcomes[0].result.Status, complete[0].result.Status)
		}
	}

	scenario := NodeOptimizationScenario{
		PoolKey:         CostPoolKey{PoolName: "p"},
		RemovedNodeName: "n-0",
		Simulation: budgetExceededPoolResult(3, 4, NodeOptimizationSimulationWork{
			CandidateCount: 3, CandidatesEvaluated: 2, BudgetExceeded: true,
		}),
	}
	got := recommendationFromScenario(scenario, nil, nil, completeNodeOptimizationPoolRecommendationEvidence(), NodeOptimizationRecommendationEvidence{}, false)
	if got.Status != NodeOptimizationRecommendationPartial || len(got.Assignments) != 0 {
		t.Fatalf("status = %s, want PARTIAL", got.Status)
	}
	if len(got.Blockers) != 1 || got.Blockers[0].Code != NodeOptimizationBudgetExceededReason ||
		!strings.Contains(got.Blockers[0].Message, "after 2 of 3 removal candidates") {
		t.Fatalf("blockers = %#v", got.Blockers)
	}
}

func deepCopyPods(pods []corev1.Pod) []corev1.Pod {
	out := make([]corev1.Pod, len(pods))
	for i := range pods {
		pods[i].DeepCopyInto(&out[i])
	}
	return out
}

func deepCopyNodes(nodes []corev1.Node) []corev1.Node {
	out := make([]corev1.Node, len(nodes))
	for i := range nodes {
		nodes[i].DeepCopyInto(&out[i])
	}
	return out
}
