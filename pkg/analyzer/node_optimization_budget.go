package analyzer

import (
	"fmt"
	"math"
	"sort"
)

// nodeOptimizationDefaultWorkLimit bounds the placement work of one N-1
// simulation pass for one cluster. Node Optimization runs inside the cluster
// scan, before the scan is published, so unbounded simulation delays every
// analyzer's publication for that cluster (REL-1A F-05).
//
// One work unit is roughly one Pod-to-node placement check, one eligible-node
// name processed, or one resident Pod visited by an affinity, anti-affinity
// or topology check. Measured on Apple Silicon (REL-1B1), marginal cost is
// about 20-35 ns per unit, so the limit bounds simulation to roughly 1-2 s
// per cluster pass there. The largest completed workload measured, ten
// failing 50-node pools (500 nodes, 4,910 Pods), used 37.4M units; a passing
// 500-node pool used 7.5M. A single failing pool of 250 nodes needs about
// 470M units because every removal candidate is tried, and is reported as
// budget-exceeded instead of delaying publication by several seconds.
const nodeOptimizationDefaultWorkLimit int64 = 50_000_000

// NodeOptimizationBudgetExceededReason is the stable blocker reason of a pool
// whose simulation stopped because the pass work budget ran out.
const NodeOptimizationBudgetExceededReason = "simulation_budget_exceeded"

// NodeOptimizationSimulationWork records how much of one pool's N-1
// simulation ran. CandidatesEvaluated counts removal attempts that finished.
type NodeOptimizationSimulationWork struct {
	CandidateCount      int
	CandidatesEvaluated int
	WorkUnits           int64
	WorkAllowance       int64
	BudgetExceeded      bool
}

// NodeOptimizationSimulationBudget records the work budget of one pass.
type NodeOptimizationSimulationBudget struct {
	WorkLimit               int64
	WorkUsed                int64
	BudgetExceededPoolCount int
}

// nodeOptimizationWorkBudget is the deterministic work budget of one
// simulation pass for one cluster. It is created per pass and never shared
// across clusters or passes.
type nodeOptimizationWorkBudget struct {
	limit int64
	used  int64
}

func newNodeOptimizationWorkBudget(limit int64) *nodeOptimizationWorkBudget {
	if limit < 0 {
		limit = 0
	}
	return &nodeOptimizationWorkBudget{limit: limit}
}

func (budget *nodeOptimizationWorkBudget) remaining() int64 {
	return budget.limit - budget.used
}

// nodeOptimizationWorkMeter is one pool's allowance drawn from the pass
// budget. A nil meter is unlimited, for direct simulator callers.
type nodeOptimizationWorkMeter struct {
	budget    *nodeOptimizationWorkBudget
	allowance int64
	used      int64
	exhausted bool
}

// charge records work that is about to run. It refuses, without recording,
// work that would exceed the allowance, and refuses everything after that, so
// the caller stops before doing unbudgeted work.
func (meter *nodeOptimizationWorkMeter) charge(units int64) bool {
	if meter == nil {
		return true
	}
	if meter.exhausted || units > meter.allowance-meter.used {
		meter.exhausted = true
		return false
	}
	meter.used += units
	meter.budget.used += units
	return true
}

func (meter *nodeOptimizationWorkMeter) usage() (used, allowance int64) {
	if meter == nil {
		return 0, 0
	}
	return meter.used, meter.allowance
}

func nodeOptimizationValidationWork(input NodeOptimizationInput) int64 {
	units := int64(len(input.Pods)) + int64(input.CandidateNodes)
	for _, pod := range input.Pods {
		units += int64(len(pod.EligibleNodeNames))
	}
	return units
}

func removalAttemptWork(nodeCount int, pods []NodeOptimizationPodInput) int64 {
	units := int64(nodeCount) + int64(len(pods))
	for _, pod := range pods {
		units += int64(len(pod.EligibleNodeNames))
	}
	return units
}

func topologySpreadWork(pod NodeOptimizationPodInput, placements []NodeOptimizationPlacement) int64 {
	var units int64
	for _, constraint := range pod.topologySpreadConstraints {
		units += int64(len(constraint.DomainNodes) + len(constraint.ExistingMatchingPodNodes) + len(placements))
	}
	return units
}

// budgetExceededNodeOptimizationResult ends one attempt that was stopped by
// the meter. Partial placements are dropped: they are not evidence of a fit.
func budgetExceededNodeOptimizationResult(result NodeOptimizationResult, stage string) NodeOptimizationResult {
	result.Status = NodeOptimizationBudgetExceeded
	result.PlacementFound = false
	result.PlacedPodCount = 0
	result.Placements = nil
	result.Blockers = []NodeOptimizationBlocker{{
		Reason:  NodeOptimizationBudgetExceededReason,
		Message: "simulation work budget exhausted " + stage,
	}}
	return result
}

// budgetExceededPoolResult is the conservative pool result when the budget
// ran out before a removal fit was found: neither SIMULATION_PASSED nor
// BLOCKED can be supported while candidates remain unevaluated.
func budgetExceededPoolResult(nodeCount, podCount int, work NodeOptimizationSimulationWork) NodeOptimizationResult {
	return NodeOptimizationResult{
		Status:         NodeOptimizationBudgetExceeded,
		CurrentNodes:   nodeCount,
		CandidateNodes: nodeCount - 1,
		TotalPodCount:  podCount,
		Blockers: []NodeOptimizationBlocker{{
			Reason: NodeOptimizationBudgetExceededReason,
			Message: fmt.Sprintf(
				"the cluster simulation work budget was exhausted after %d of %d removal candidates were evaluated without a fit; feasibility was neither proved nor rejected",
				work.CandidatesEvaluated,
				work.CandidateCount,
			),
		}},
		Caveats: nodeOptimizationSimulationCaveats(),
	}
}

// nodeOptimizationPoolSimulation is one pool's N-1 simulation input, collected
// while scenarios are built so that the budget can be divided across pools.
type nodeOptimizationPoolSimulation struct {
	key       CostPoolKey
	nodeNames []string
	// nodeCapacities is each pool node's own capacity for simulated Pods.
	nodeCapacities map[string]nodeOptimizationNodeCapacity
	pods           []NodeOptimizationPodInput
	// fixedLoads and unavailableNodes are keyed by pool node name; see
	// NodeOptimizationInput.
	fixedLoads       map[string]nodeOptimizationNodeLoad
	unavailableNodes map[string]struct{}
	// nodeStates and staticPods are disclosure evidence, keyed by node name;
	// the simulation itself does not read them.
	nodeStates map[string]nodeOptimizationNodeState
	staticPods map[string][]string
}

type nodeOptimizationPoolOutcome struct {
	removedNodeName    string
	candidateNodeNames []string
	result             NodeOptimizationResult
	work               NodeOptimizationSimulationWork
	attempts           []nodeOptimizationCandidateAttempt
}

// simulateNodeOptimizationPools runs every pool against one shared budget and
// returns outcomes in input order.
//
// Pools run in ascending order of estimated work, and each pool may use an
// equal share of what remains: remaining work / pools not yet run. Work a pool
// does not need flows to the pools after it. An expensive pool therefore
// cannot starve cheaper pools, every pool gets an outcome, and no pool's
// share depends on its name. The order is deterministic: estimate, then input
// order.
func simulateNodeOptimizationPools(
	pools []nodeOptimizationPoolSimulation,
	budget *nodeOptimizationWorkBudget,
) []nodeOptimizationPoolOutcome {
	order := make([]int, len(pools))
	estimates := make([]float64, len(pools))
	for i, pool := range pools {
		order[i] = i
		nodes := float64(len(pool.nodeNames))
		estimates[i] = nodes * math.Max(nodes-1, 1) * float64(len(pool.pods)+1)
	}
	sort.SliceStable(order, func(i, j int) bool {
		return estimates[order[i]] < estimates[order[j]]
	})

	outcomes := make([]nodeOptimizationPoolOutcome, len(pools))
	for position, poolIndex := range order {
		pool := pools[poolIndex]
		meter := &nodeOptimizationWorkMeter{
			budget:    budget,
			allowance: budget.remaining() / int64(len(order)-position),
		}
		outcomes[poolIndex] = simulateNMinusOneNodeRemoval(pool, meter)
	}
	return outcomes
}
