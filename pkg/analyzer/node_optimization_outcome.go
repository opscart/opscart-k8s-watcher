package analyzer

import (
	"net/url"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// The simulation model a result was produced by. Bump the version whenever
// placement, proof or classification semantics change, so a displayed result
// can be tied to the rules that produced it.
const (
	NodeOptimizationAlgorithm        = "same-shape-n-minus-1-best-fit-decreasing"
	NodeOptimizationAlgorithmVersion = "1.3.0"
	// NodeOptimizationModeFullPoolConsolidation removes one node and
	// redistributes every modeled movable Pod of the pool, including Pods
	// already running on retained nodes. It is not a drain prediction.
	NodeOptimizationModeFullPoolConsolidation = "full_pool_consolidation"
)

// NodeOptimizationClassification is the structured outcome a consumer renders
// instead of parsing status text or messages.
type NodeOptimizationClassification string

const (
	// Feasible: a complete assignment of every modeled movable Pod was found.
	NodeOptimizationClassificationFeasible NodeOptimizationClassification = "feasible"
	// Blocked: a proof shows the removal cannot fit under the modeled rules.
	NodeOptimizationClassificationBlocked NodeOptimizationClassification = "blocked"
	// Inconclusive: the search neither found a fit nor proved there is none,
	// including when the work budget ran out.
	NodeOptimizationClassificationInconclusive NodeOptimizationClassification = "inconclusive"
	// InsufficientEvidence: required evidence was missing, inconsistent or
	// unsupported, so the result cannot be trusted either way.
	NodeOptimizationClassificationInsufficientEvidence NodeOptimizationClassification = "insufficient_evidence"
	// NoApplicableCandidate: the pool has fewer than two nodes, so no N-1
	// removal applies.
	NodeOptimizationClassificationNoApplicableCandidate NodeOptimizationClassification = "no_applicable_candidate"
	// NotEvaluated is used only for candidate outcomes that were not run.
	NodeOptimizationClassificationNotEvaluated NodeOptimizationClassification = "not_evaluated"
)

// NodeOptimizationProofKind names what established a feasible or blocked
// classification. Inconclusive and insufficient-evidence results have none.
type NodeOptimizationProofKind string

const (
	NodeOptimizationProofAssignment            NodeOptimizationProofKind = "assignment"
	NodeOptimizationProofAggregateCPU          NodeOptimizationProofKind = "aggregate_cpu_shortfall"
	NodeOptimizationProofAggregateMemory       NodeOptimizationProofKind = "aggregate_memory_shortfall"
	NodeOptimizationProofAggregatePodSlots     NodeOptimizationProofKind = "aggregate_pod_slot_shortfall"
	NodeOptimizationProofPodExceedsNode        NodeOptimizationProofKind = "pod_exceeds_eligible_node_capacity"
	NodeOptimizationProofNoEligibleDestination NodeOptimizationProofKind = "no_eligible_destination"
)

// NodeOptimizationProofScope says whether a proof covers one removal candidate
// or every candidate of the pool.
type NodeOptimizationProofScope string

const (
	NodeOptimizationProofScopeCandidate     NodeOptimizationProofScope = "candidate"
	NodeOptimizationProofScopeAllCandidates NodeOptimizationProofScope = "all_candidates"
)

// NodeOptimizationNotEvaluatedReason explains why a candidate was not run.
// Candidates are never evaluated only to complete a report.
type NodeOptimizationNotEvaluatedReason string

const (
	NodeOptimizationNotEvaluatedFeasibleFound        NodeOptimizationNotEvaluatedReason = "feasible_candidate_found"
	NodeOptimizationNotEvaluatedBudgetExhausted      NodeOptimizationNotEvaluatedReason = "budget_exhausted"
	NodeOptimizationNotEvaluatedInsufficientEvidence NodeOptimizationNotEvaluatedReason = "insufficient_evidence"
)

// NodeOptimizationCandidateOutcome is the compact result of one removal
// candidate. Placements are kept only for the selected candidate.
type NodeOptimizationCandidateOutcome struct {
	Node               string
	Evaluated          bool
	Classification     NodeOptimizationClassification
	NotEvaluatedReason NodeOptimizationNotEvaluatedReason
	ProofKind          NodeOptimizationProofKind
	// ReasonCode and RawReason identify the first blocker of an evaluated
	// candidate that did not fit; Pod is that blocker's Pod, when it has one.
	ReasonCode string
	RawReason  string
	Pod        string
	// SchedulingStateKnown reports whether Readiness and Unschedulable come
	// from Node evidence. Readiness is empty when the Ready condition is
	// missing or contradictory.
	SchedulingStateKnown bool
	Readiness            corev1.ConditionStatus
	Unschedulable        bool
}

// NodeOptimizationShortfall is an exact quantity behind a capacity blocker.
// Amount is Requested minus Available. Staying is demand that runs on retained
// nodes outside usable capacity and could stay there; an aggregate shortfall
// is a proof only when Requested minus Staying still exceeds Available.
type NodeOptimizationShortfall struct {
	Resource  string // "cpu_milli", "memory_bytes" or "pods"
	Requested int64
	Available int64
	Staying   int64
	Amount    int64
}

// NodeOptimizationSnapshotMetadata identifies the acquisition snapshot a
// result was computed from. Zero values mean the caller did not supply them;
// they are never replaced with page or report time.
type NodeOptimizationSnapshotMetadata struct {
	ClusterID       string
	Generation      uint64
	PublishedAt     time.Time
	NodesObservedAt time.Time
	PodsObservedAt  time.Time
}

// NodeOptimizationSimulationModel explains what the simulation models.
type NodeOptimizationSimulationModel struct {
	Algorithm        string
	AlgorithmVersion string
	Mode             string
	// RedistributesRetainedWorkloads is true: Pods already on retained nodes
	// may be moved in the simulated assignment.
	RedistributesRetainedWorkloads bool
	// PredictsDrain is false: the result is not a prediction of draining the
	// candidate node.
	PredictsDrain bool
	Snapshot      NodeOptimizationSnapshotMetadata
}

// NodeOptimizationFixedOverhead is load that never moves, summed over the
// retained nodes of the selected candidate. Usable capacity already excludes
// it. Known is false when no candidate was selected or a sum overflowed.
type NodeOptimizationFixedOverhead struct {
	Known                       bool
	DaemonSetCount              int
	DaemonSetCPUPerNodeMilli    int64
	DaemonSetMemoryPerNodeBytes int64
	DaemonSetCPUMilli           int64
	DaemonSetMemoryBytes        int64
	DaemonSetPodSlots           int64
	StaticPodCount              int64
	StaticCPUMilli              int64
	StaticMemoryBytes           int64
	TotalCPUMilli               int64
	TotalMemoryBytes            int64
	TotalPodSlots               int64
}

// NodeOptimizationCandidateDisclosure is operational context for the
// selected candidate, kept apart from the placement result.
type NodeOptimizationCandidateDisclosure struct {
	CandidateStateKnown    bool
	CandidateReadiness     corev1.ConditionStatus
	CandidateUnschedulable bool
	// CandidateUnavailable means the candidate already does not accept new
	// Pods (not Ready=True, or cordoned): removing it is not a healthy-node
	// consolidation.
	CandidateUnavailable bool
	// StaticPods run on the candidate. They are not rescheduled; they stop
	// when the node is removed.
	StaticPods []string
	// UnavailableRetainedNodes are retained nodes excluded from usable
	// capacity because they are not Ready=True or are cordoned.
	UnavailableRetainedNodes []string
	// RetainedNodesWithoutEligibleWorkload are available retained nodes that
	// no considered Pod may use, also excluded from usable capacity.
	RetainedNodesWithoutEligibleWorkload int
}

// NodeOptimizationCheckOutcome is how one check ended for a recommendation.
type NodeOptimizationCheckOutcome string

const (
	NodeOptimizationCheckPassed               NodeOptimizationCheckOutcome = "passed"
	NodeOptimizationCheckBlocked              NodeOptimizationCheckOutcome = "blocked"
	NodeOptimizationCheckNotEvaluated         NodeOptimizationCheckOutcome = "not_evaluated"
	NodeOptimizationCheckUnsupported          NodeOptimizationCheckOutcome = "unsupported"
	NodeOptimizationCheckInsufficientEvidence NodeOptimizationCheckOutcome = "insufficient_evidence"
)

// NodeOptimizationCheckResult pairs a check with its outcome.
type NodeOptimizationCheckResult struct {
	Check   NodeOptimizationVerifiedCheck
	Outcome NodeOptimizationCheckOutcome
}

// NodeOptimizationSingleNodePool records a pool with one node, which has no
// N-1 candidate but must still be reported.
type NodeOptimizationSingleNodePool struct {
	PoolKey  CostPoolKey
	NodeName string
}

// NodeOptimizationPoolID is a stable identity for a pool, distinct for pools
// that share a display name. Each field is escaped, so the separator is
// unambiguous.
func NodeOptimizationPoolID(key CostPoolKey) string {
	fields := []string{key.Provider, key.PoolName, key.InstanceType, key.CapacityType, key.Region, key.OS, key.Architecture}
	for i, field := range fields {
		fields[i] = url.QueryEscape(field)
	}
	return strings.Join(fields, ":")
}

// nodeOptimizationNodeState is a pool node's scheduling availability.
type nodeOptimizationNodeState struct {
	readiness     corev1.ConditionStatus
	unschedulable bool
}

func (state nodeOptimizationNodeState) unavailable() bool {
	return state.readiness != corev1.ConditionTrue || state.unschedulable
}

// nodeOptimizationCandidateAttempt is the compact record the candidate loop
// keeps for each node; it holds no placements.
type nodeOptimizationCandidateAttempt struct {
	node         string
	status       NodeOptimizationStatus
	reason       string
	pod          string
	notEvaluated NodeOptimizationNotEvaluatedReason
}

func newNodeOptimizationCandidateAttempt(node string, result NodeOptimizationResult) nodeOptimizationCandidateAttempt {
	attempt := nodeOptimizationCandidateAttempt{node: node, status: result.Status}
	if len(result.Blockers) > 0 {
		attempt.reason = result.Blockers[0].Reason
		attempt.pod = result.Blockers[0].Pod
	}
	return attempt
}

// markUnevaluatedCandidates gives every candidate without a result the reason
// it was not run.
func markUnevaluatedCandidates(attempts []nodeOptimizationCandidateAttempt, reason NodeOptimizationNotEvaluatedReason) {
	for i := range attempts {
		if attempts[i].status == "" && attempts[i].notEvaluated == "" {
			attempts[i].notEvaluated = reason
		}
	}
}

func nodeOptimizationCandidateClassification(status NodeOptimizationStatus) NodeOptimizationClassification {
	switch status {
	case NodeOptimizationFit:
		return NodeOptimizationClassificationFeasible
	case NodeOptimizationBlockedAggregate, NodeOptimizationBlockedPodSize, NodeOptimizationBlockedEligibility:
		return NodeOptimizationClassificationBlocked
	case NodeOptimizationPlacementNotFound:
		return NodeOptimizationClassificationInconclusive
	default:
		return NodeOptimizationClassificationInsufficientEvidence
	}
}

// nodeOptimizationProofKind derives the proof behind a fit or a proven
// rejection from its status and first blocker.
func nodeOptimizationProofKind(status NodeOptimizationStatus, reason string) NodeOptimizationProofKind {
	switch status {
	case NodeOptimizationFit:
		return NodeOptimizationProofAssignment
	case NodeOptimizationBlockedPodSize:
		return NodeOptimizationProofPodExceedsNode
	case NodeOptimizationBlockedEligibility:
		return NodeOptimizationProofNoEligibleDestination
	case NodeOptimizationBlockedAggregate:
		switch reason {
		case "aggregate_cpu_capacity":
			return NodeOptimizationProofAggregateCPU
		case "aggregate_memory_capacity":
			return NodeOptimizationProofAggregateMemory
		case "aggregate_pod_capacity":
			return NodeOptimizationProofAggregatePodSlots
		}
	}
	return ""
}

func buildNodeOptimizationCandidateOutcomes(
	attempts []nodeOptimizationCandidateAttempt,
	states map[string]nodeOptimizationNodeState,
) []NodeOptimizationCandidateOutcome {
	outcomes := make([]NodeOptimizationCandidateOutcome, 0, len(attempts))
	for _, attempt := range attempts {
		outcome := NodeOptimizationCandidateOutcome{Node: attempt.node}
		if state, ok := states[attempt.node]; ok {
			outcome.SchedulingStateKnown = true
			outcome.Readiness = state.readiness
			outcome.Unschedulable = state.unschedulable
		}
		if attempt.status == "" {
			outcome.Classification = NodeOptimizationClassificationNotEvaluated
			outcome.NotEvaluatedReason = attempt.notEvaluated
		} else {
			outcome.Evaluated = true
			outcome.Classification = nodeOptimizationCandidateClassification(attempt.status)
			outcome.ProofKind = nodeOptimizationProofKind(attempt.status, attempt.reason)
			outcome.RawReason = attempt.reason
			if attempt.reason != "" {
				outcome.ReasonCode = recommendationReasonCode(attempt.reason)
			}
			outcome.Pod = attempt.pod
		}
		outcomes = append(outcomes, outcome)
	}
	return outcomes
}

// finishNodeOptimizationScenario records the pool's simulation outcome and the
// evidence about its selected candidate on the scenario.
func finishNodeOptimizationScenario(
	scenario *NodeOptimizationScenario,
	outcome nodeOptimizationPoolOutcome,
	pool nodeOptimizationPoolSimulation,
) {
	scenario.RemovedNodeName = outcome.removedNodeName
	scenario.CandidateNodeNames = append([]string(nil), outcome.candidateNodeNames...)
	scenario.Simulation = outcome.result
	scenario.Work = outcome.work
	scenario.CandidateOutcomes = buildNodeOptimizationCandidateOutcomes(outcome.attempts, pool.nodeStates)

	disclosure := NodeOptimizationCandidateDisclosure{
		StaticPods: append([]string(nil), pool.staticPods[outcome.removedNodeName]...),
	}
	sort.Strings(disclosure.StaticPods)
	if state, ok := pool.nodeStates[outcome.removedNodeName]; ok {
		disclosure.CandidateStateKnown = true
		disclosure.CandidateReadiness = state.readiness
		disclosure.CandidateUnschedulable = state.unschedulable
		disclosure.CandidateUnavailable = state.unavailable()
	}
	for _, name := range outcome.candidateNodeNames {
		if _, unavailable := pool.unavailableNodes[name]; unavailable {
			disclosure.UnavailableRetainedNodes = append(disclosure.UnavailableRetainedNodes, name)
		}
	}
	if simulation := outcome.result; simulation.Status != NodeOptimizationBudgetExceeded && simulation.Status != NodeOptimizationInvalidInput {
		ineligible := simulation.CandidateNodes - simulation.UsableCandidateNodes - len(disclosure.UnavailableRetainedNodes)
		if ineligible > 0 {
			disclosure.RetainedNodesWithoutEligibleWorkload = ineligible
		}
	}
	scenario.Disclosure = disclosure
	scenario.FixedOverhead = nodeOptimizationRetainedOverhead(*scenario, pool, outcome.candidateNodeNames)
}

// nodeOptimizationRetainedOverhead sums DaemonSet and static Pod load over
// the retained nodes. It reports Known=false rather than a wrapped value.
func nodeOptimizationRetainedOverhead(
	scenario NodeOptimizationScenario,
	pool nodeOptimizationPoolSimulation,
	retained []string,
) NodeOptimizationFixedOverhead {
	overhead := NodeOptimizationFixedOverhead{
		DaemonSetCount:              scenario.DaemonSetCount,
		DaemonSetCPUPerNodeMilli:    scenario.DaemonSetCPUPerNodeMilli,
		DaemonSetMemoryPerNodeBytes: scenario.DaemonSetMemoryPerNodeBytes,
	}
	if len(retained) == 0 {
		return overhead
	}
	nodes := int64(len(retained))
	var ok [9]bool
	overhead.DaemonSetCPUMilli, ok[0] = checkedMulInt64(scenario.DaemonSetCPUPerNodeMilli, nodes)
	overhead.DaemonSetMemoryBytes, ok[1] = checkedMulInt64(scenario.DaemonSetMemoryPerNodeBytes, nodes)
	overhead.DaemonSetPodSlots, ok[2] = checkedMulInt64(int64(scenario.DaemonSetCount), nodes)
	ok[3], ok[4], ok[5] = true, true, true
	for _, name := range retained {
		load := pool.fixedLoads[name]
		var cpuOK, memOK, podsOK bool
		overhead.StaticCPUMilli, cpuOK = checkedAddInt64(overhead.StaticCPUMilli, load.cpuMilli)
		overhead.StaticMemoryBytes, memOK = checkedAddInt64(overhead.StaticMemoryBytes, load.memBytes)
		overhead.StaticPodCount, podsOK = checkedAddInt64(overhead.StaticPodCount, load.pods)
		ok[3], ok[4], ok[5] = ok[3] && cpuOK, ok[4] && memOK, ok[5] && podsOK
	}
	overhead.TotalCPUMilli, ok[6] = checkedAddInt64(overhead.DaemonSetCPUMilli, overhead.StaticCPUMilli)
	overhead.TotalMemoryBytes, ok[7] = checkedAddInt64(overhead.DaemonSetMemoryBytes, overhead.StaticMemoryBytes)
	overhead.TotalPodSlots, ok[8] = checkedAddInt64(overhead.DaemonSetPodSlots, overhead.StaticPodCount)
	for _, valid := range ok {
		if !valid {
			return NodeOptimizationFixedOverhead{
				DaemonSetCount:              scenario.DaemonSetCount,
				DaemonSetCPUPerNodeMilli:    scenario.DaemonSetCPUPerNodeMilli,
				DaemonSetMemoryPerNodeBytes: scenario.DaemonSetMemoryPerNodeBytes,
			}
		}
	}
	overhead.Known = true
	return overhead
}
