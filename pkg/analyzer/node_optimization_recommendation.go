package analyzer

import (
	"fmt"
	"math"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// NodeOptimizationRecommendationStatus describes a read-only recommendation
// stage. No status in this taxonomy authorizes execution.
type NodeOptimizationRecommendationStatus string

const (
	// NodeOptimizationRecommendationObservation records measured snapshot facts
	// before a removable-node candidate exists.
	NodeOptimizationRecommendationObservation NodeOptimizationRecommendationStatus = "OBSERVATION"
	// NodeOptimizationRecommendationCandidate identifies a deterministic N-1
	// candidate that has not yet passed all modeled pre-checks.
	NodeOptimizationRecommendationCandidate NodeOptimizationRecommendationStatus = "CANDIDATE"
	// NodeOptimizationRecommendationPreCheckPassed means supported evidence and
	// input checks passed, but a complete placement proof is not yet present.
	NodeOptimizationRecommendationPreCheckPassed NodeOptimizationRecommendationStatus = "PRE_CHECK_PASSED"
	// NodeOptimizationRecommendationSimulationPassed means the modeled movable
	// Pods fit on the retained nodes under the modeled constraints when all of
	// them are redistributed together. It is not a drain plan and does not
	// authorize execution.
	NodeOptimizationRecommendationSimulationPassed NodeOptimizationRecommendationStatus = "SIMULATION_PASSED"
	// NodeOptimizationRecommendationBlocked means sufficient supported evidence
	// proved that a hard modeled constraint is not satisfied: an aggregate
	// capacity shortfall, a Pod larger than every node it may use, or a Pod on
	// the removed node with no eligible destination. A failed placement
	// attempt alone never yields BLOCKED.
	NodeOptimizationRecommendationBlocked NodeOptimizationRecommendationStatus = "BLOCKED"
	// NodeOptimizationRecommendationPartial means incomplete or unsupported
	// evidence prevented either a positive proof or a supported hard rejection.
	NodeOptimizationRecommendationPartial NodeOptimizationRecommendationStatus = "PARTIAL"
)

// NodeOptimizationVerifiedCheck is a stable identifier for a modeled check.
// A scenario lists the checks that apply to it; a recommendation's
// VerifiedChecks lists only those that passed, and CheckResults gives every
// applicable check its outcome.
type NodeOptimizationVerifiedCheck string

const (
	NodeOptimizationCheckCPUCapacity             NodeOptimizationVerifiedCheck = "cpu_capacity"
	NodeOptimizationCheckMemoryCapacity          NodeOptimizationVerifiedCheck = "memory_capacity"
	NodeOptimizationCheckPodResourceRequests     NodeOptimizationVerifiedCheck = "pod_resource_requests"
	NodeOptimizationCheckNodeSelector            NodeOptimizationVerifiedCheck = "node_selector"
	NodeOptimizationCheckRequiredNodeAffinity    NodeOptimizationVerifiedCheck = "required_node_affinity"
	NodeOptimizationCheckTaintsTolerations       NodeOptimizationVerifiedCheck = "taints_tolerations"
	NodeOptimizationCheckCordonState             NodeOptimizationVerifiedCheck = "cordon_state"
	NodeOptimizationCheckDaemonSetOverhead       NodeOptimizationVerifiedCheck = "daemonset_overhead"
	NodeOptimizationCheckTopologySpread          NodeOptimizationVerifiedCheck = "hard_topology_spread"
	NodeOptimizationCheckRequiredPodAffinity     NodeOptimizationVerifiedCheck = "required_pod_affinity"
	NodeOptimizationCheckRequiredPodAntiAffinity NodeOptimizationVerifiedCheck = "required_pod_anti_affinity"
	NodeOptimizationCheckPersistentVolume        NodeOptimizationVerifiedCheck = "pvc_pv_storage_topology"
	NodeOptimizationCheckAllocatablePodLimits    NodeOptimizationVerifiedCheck = "allocatable_pod_limits"
	NodeOptimizationCheckNodeReadiness           NodeOptimizationVerifiedCheck = "node_readiness"
	NodeOptimizationCheckStaticPods              NodeOptimizationVerifiedCheck = "static_pod_handling"
	NodeOptimizationCheckUsableCapacity          NodeOptimizationVerifiedCheck = "usable_capacity"
	NodeOptimizationCheckHostPorts               NodeOptimizationVerifiedCheck = "host_ports"
	// NodeOptimizationCheckSupportedSemantics records whether every
	// scheduling rule the pool's Pods use is modeled. It appears only in
	// CheckResults.
	NodeOptimizationCheckSupportedSemantics NodeOptimizationVerifiedCheck = "supported_scheduling_semantics"
)

// NodeOptimizationRecommendationAssignment is auditable placement evidence for
// one movable Pod. SourceNode is snapshot evidence; DestinationNode is the
// simulator's concrete retained-node assignment.
type NodeOptimizationRecommendationAssignment struct {
	Namespace       string
	PodName         string
	SourceNode      string
	DestinationNode string
}

// NodeOptimizationRecommendationReason is a concise product-facing reason
// while retaining the simulator's raw reason identifier and diagnostic text.
type NodeOptimizationRecommendationReason struct {
	Code      string
	Pod       string
	Node      string
	Message   string
	RawReason string
	// Shortfalls are the exact quantities behind a capacity blocker, when
	// the simulation computed them. Other blockers have none.
	Shortfalls []NodeOptimizationShortfall
}

// NodeOptimizationRecommendationEvidence summarizes either pool-scoped or
// snapshot-wide evidence. Recommendation.Evidence is status-bearing for its
// pool; SnapshotEvidence is audit context and does not independently downgrade
// an unrelated pool.
type NodeOptimizationRecommendationEvidence struct {
	Complete                      bool
	EvidenceIncomplete            bool
	UnscopedEvidenceIncomplete    bool
	SkippedPoolCount              int
	ExcludedPodCount              int
	UnresolvedPodCount            int
	UnresolvedNodeCount           int
	DuplicatePodCount             int
	DuplicateNodeCount            int
	UnsupportedConstraintPodCount int
	SchedulingBlockedPodCount     int
	Warnings                      []string
}

// NodeOptimizationRecommendation is a read-only explanation of one evaluated
// scenario, or an aggregate observation/partial result when no scenario exists.
// SIMULATION_PASSED means the modeled workloads fit under the modeled
// constraints. It never means that immediate drain, eviction, or deletion is
// safe.
type NodeOptimizationRecommendation struct {
	Status  NodeOptimizationRecommendationStatus
	Summary string

	PoolKey              CostPoolKey
	CandidateRemovedNode string
	CurrentNodeCount     int
	CandidateNodeCount   int

	PodsConsidered int
	PodsAssigned   int

	// Retained capacity is usable capacity: the free CPU, memory and Pod
	// slots of the UsableCandidateNodeCount retained nodes that are Ready,
	// not cordoned, and eligible for at least one considered Pod.
	UsableCandidateNodeCount      int
	RetainedCPUCapacityMilli      int64
	RetainedMemoryCapacityBytes   int64
	RetainedPodCapacity           int64
	AggregateCPURequestedMilli    int64
	AggregateMemoryRequestedBytes int64
	CPUHeadroomMilli              int64
	MemoryHeadroomBytes           int64
	CPUHeadroomPercent            *float64
	MemoryHeadroomPercent         *float64

	Assignments    []NodeOptimizationRecommendationAssignment
	VerifiedChecks []NodeOptimizationVerifiedCheck
	Blockers       []NodeOptimizationRecommendationReason
	Caveats        []string
	// ConfigurationWarnings are cluster configuration inconsistencies that
	// did not change the modeled scheduling, such as a bound claim whose
	// StorageClass differs from its volume's.
	ConfigurationWarnings []string
	// NodeAllocatable is the range of the pool's per-node allocatable
	// resources, copied from the scenario.
	NodeAllocatable NodeOptimizationNodeAllocatable
	NotEvaluated    []string
	// Evidence contains only evidence relevant to this recommendation's pool.
	Evidence NodeOptimizationRecommendationEvidence
	// SnapshotEvidence is scan-wide health context. Only Evidence and genuinely
	// unscoped corruption participate in this pool recommendation's status.
	SnapshotEvidence NodeOptimizationRecommendationEvidence

	// The fields below are the structured evidence contract. Classification
	// and ProofKind are what a consumer renders; Status is kept for existing
	// consumers. See node_optimization_outcome.go.
	PoolID         string
	Classification NodeOptimizationClassification
	ProofKind      NodeOptimizationProofKind
	ProofScope     NodeOptimizationProofScope
	Model          NodeOptimizationSimulationModel
	// CandidateOutcomes has one entry per pool node; EvaluatedCandidateCount
	// of TotalCandidateCount were run before a fit, the end of the
	// candidates, or budget exhaustion stopped the loop.
	CandidateOutcomes       []NodeOptimizationCandidateOutcome
	EvaluatedCandidateCount int
	TotalCandidateCount     int
	BudgetExhausted         bool
	// PodSlotsRequested is the movable Pod count. PodSlotHeadroom is
	// RetainedPodCapacity minus that count, nil when capacity was not
	// computed.
	PodSlotsRequested int64
	PodSlotHeadroom   *int64
	FixedOverhead     NodeOptimizationFixedOverhead
	Disclosure        NodeOptimizationCandidateDisclosure
	// CheckResults gives every applicable check its outcome. VerifiedChecks
	// lists only the checks that passed.
	CheckResults []NodeOptimizationCheckResult
	// Constraints groups the unmodeled constraints that kept this pool from
	// being simulated. CapacityObservation holds resource-only capacity facts
	// for such a pool; it is not a placement result and never makes the pool
	// feasible.
	Constraints         NodeOptimizationConstraintEvidence
	CapacityObservation *NodeOptimizationCapacityObservation
}

var nodeOptimizationNotEvaluated = []string{
	"application-level readiness",
	"cloud node provisioning or termination",
	"CSI volume attach or detach execution",
	"drain or eviction execution",
	"PodDisruptionBudget and disruption timing",
	"runtime resource consumption (requests are modeled, not observed usage)",
}

// BuildNodeOptimizationRecommendations converts simulator output into a stable
// read-only product contract. It performs no placement, Kubernetes, cloud, or
// pricing work.
func BuildNodeOptimizationRecommendations(
	summary NodeOptimizationSnapshotSummary,
	pods []corev1.Pod,
) []NodeOptimizationRecommendation {
	podSources, podSourceCounts := nodeOptimizationPodSourceIndex(pods)
	snapshotEvidence := nodeOptimizationRecommendationEvidence(summary)
	poolEvidence := nodeOptimizationPoolRecommendationEvidence(summary.PoolEvidence)
	recommendations := make([]NodeOptimizationRecommendation, 0, len(summary.Scenarios)+len(poolEvidence))
	evaluatedPools := make(map[CostPoolKey]struct{}, len(summary.Scenarios))
	for _, scenario := range summary.Scenarios {
		evidence, found := poolEvidence[scenario.PoolKey]
		if !found {
			evidence = completeNodeOptimizationPoolRecommendationEvidence()
		}
		recommendation := recommendationFromScenario(
			scenario,
			podSources,
			podSourceCounts,
			evidence,
			snapshotEvidence,
			summary.UnscopedEvidenceIncomplete || !evidence.Complete,
		)
		sortRecommendationReasons(recommendation.Blockers)
		recommendations = append(recommendations, recommendation)
		evaluatedPools[scenario.PoolKey] = struct{}{}
	}

	for _, scoped := range summary.PoolEvidence {
		if _, evaluated := evaluatedPools[scoped.PoolKey]; evaluated {
			continue
		}
		evidence := poolEvidence[scoped.PoolKey]
		blockers := recommendationEvidenceReasons(evidence.Warnings)
		if len(blockers) == 0 {
			blockers = append(blockers, NodeOptimizationRecommendationReason{
				Code:    "incomplete_or_unsupported_evidence",
				Message: "pool evidence was incomplete or unsupported",
			})
		}
		sortRecommendationReasons(blockers)
		candidates := skippedPoolCandidateOutcomes(scoped.NodeNames)
		recommendations = append(recommendations, NodeOptimizationRecommendation{
			Status:              NodeOptimizationRecommendationPartial,
			Summary:             "Scheduling feasibility could not be proved or rejected because required pool evidence or semantics were incomplete.",
			PoolKey:             scoped.PoolKey,
			Blockers:            blockers,
			NotEvaluated:        nodeOptimizationNotEvaluatedList(),
			Evidence:            evidence,
			SnapshotEvidence:    snapshotEvidence,
			PoolID:              NodeOptimizationPoolID(scoped.PoolKey),
			Classification:      NodeOptimizationClassificationInsufficientEvidence,
			CandidateOutcomes:   candidates,
			TotalCandidateCount: len(candidates),
			CheckResults:        nodeOptimizationCheckResults(nil, NodeOptimizationClassificationInsufficientEvidence, blockers),
			Constraints:         scoped.Constraints,
			CapacityObservation: scoped.CapacityObservation,
		})
		evaluatedPools[scoped.PoolKey] = struct{}{}
	}

	for _, pool := range summary.SingleNodePools {
		if _, evaluated := evaluatedPools[pool.PoolKey]; evaluated {
			continue
		}
		evidence, found := poolEvidence[pool.PoolKey]
		if !found {
			evidence = completeNodeOptimizationPoolRecommendationEvidence()
		}
		recommendations = append(recommendations, singleNodePoolRecommendation(pool, evidence, snapshotEvidence))
		evaluatedPools[pool.PoolKey] = struct{}{}
	}

	if len(recommendations) == 0 {
		status := NodeOptimizationRecommendationObservation
		classification := NodeOptimizationClassificationNoApplicableCandidate
		summaryText := "No same-shape N-1 candidate was evaluated."
		var blockers []NodeOptimizationRecommendationReason
		if summary.UnscopedEvidenceIncomplete || !snapshotEvidence.Complete {
			status = NodeOptimizationRecommendationPartial
			classification = NodeOptimizationClassificationInsufficientEvidence
			summaryText = "Scheduling feasibility could not be proved or rejected because required evidence or semantics were incomplete."
			blockers = recommendationEvidenceReasons(snapshotEvidence.Warnings)
		}
		recommendations = append(recommendations, NodeOptimizationRecommendation{
			Status:           status,
			Classification:   classification,
			Summary:          summaryText,
			Blockers:         blockers,
			NotEvaluated:     nodeOptimizationNotEvaluatedList(),
			Evidence:         snapshotEvidence,
			SnapshotEvidence: snapshotEvidence,
			CheckResults:     nodeOptimizationCheckResults(nil, classification, blockers),
		})
	}

	model := nodeOptimizationSimulationModel(summary.Snapshot)
	for i := range recommendations {
		recommendations[i].Model = model
	}

	sort.Slice(recommendations, func(i, j int) bool {
		if poolI, poolJ := costPoolKeySortValue(recommendations[i].PoolKey), costPoolKeySortValue(recommendations[j].PoolKey); poolI != poolJ {
			return poolI < poolJ
		}
		return recommendations[i].CandidateRemovedNode < recommendations[j].CandidateRemovedNode
	})
	return recommendations
}

func recommendationFromScenario(
	scenario NodeOptimizationScenario,
	podSources map[string]string,
	podSourceCounts map[string]int,
	evidence NodeOptimizationRecommendationEvidence,
	snapshotEvidence NodeOptimizationRecommendationEvidence,
	partialEvidence bool,
) NodeOptimizationRecommendation {
	recommendation := recommendationStatusFromScenario(scenario, podSources, podSourceCounts, evidence, snapshotEvidence, partialEvidence)
	applyNodeOptimizationScenarioContract(&recommendation, scenario, partialEvidence)
	return recommendation
}

// recommendationStatusFromScenario decides Status, Summary, blockers and the
// verified capacity figures from one scenario.
func recommendationStatusFromScenario(
	scenario NodeOptimizationScenario,
	podSources map[string]string,
	podSourceCounts map[string]int,
	evidence NodeOptimizationRecommendationEvidence,
	snapshotEvidence NodeOptimizationRecommendationEvidence,
	partialEvidence bool,
) NodeOptimizationRecommendation {
	simulation := scenario.Simulation
	recommendation := NodeOptimizationRecommendation{
		PoolKey:                       scenario.PoolKey,
		CandidateRemovedNode:          scenario.RemovedNodeName,
		CurrentNodeCount:              simulation.CurrentNodes,
		CandidateNodeCount:            simulation.CandidateNodes,
		PodsConsidered:                simulation.TotalPodCount,
		UsableCandidateNodeCount:      simulation.UsableCandidateNodes,
		RetainedCPUCapacityMilli:      simulation.CandidateCPUCapacityMilli,
		RetainedMemoryCapacityBytes:   simulation.CandidateMemoryCapacityBytes,
		RetainedPodCapacity:           simulation.CandidatePodCapacity,
		AggregateCPURequestedMilli:    simulation.TotalCPURequestMilli,
		AggregateMemoryRequestedBytes: simulation.TotalMemoryRequestBytes,
		CPUHeadroomMilli:              simulation.CPUHeadroomMilli,
		MemoryHeadroomBytes:           simulation.MemoryHeadroomBytes,
		VerifiedChecks:                normalizeVerifiedChecks(scenario.VerifiedChecks),
		Caveats:                       recommendationCaveats(scenario),
		ConfigurationWarnings:         append([]string(nil), scenario.ConfigurationWarnings...),
		NodeAllocatable:               scenario.NodeAllocatable,
		NotEvaluated:                  nodeOptimizationNotEvaluatedList(),
		Evidence:                      evidence,
		SnapshotEvidence:              snapshotEvidence,
		Blockers:                      normalizeSimulationBlockers(simulation.Blockers, scenario.RemovedNodeName),
	}

	if partialEvidence || simulation.Status == NodeOptimizationInvalidInput {
		recommendation.Status = NodeOptimizationRecommendationPartial
		recommendation.Summary = "Scheduling feasibility could not be proved or rejected because required evidence or semantics were incomplete."
		recommendation.Blockers = append(recommendation.Blockers, recommendationEvidenceReasons(evidence.Warnings)...)
		return recommendation
	}

	if simulation.Status == NodeOptimizationBudgetExceeded {
		recommendation.Status = NodeOptimizationRecommendationPartial
		recommendation.Summary = "Scheduling feasibility could not be proved or rejected because the simulation work budget was exhausted before evaluation completed."
		return recommendation
	}

	if simulation.PlacementFound {
		if simulation.Status != NodeOptimizationFit || len(simulation.Blockers) != 0 {
			recommendation.Status = NodeOptimizationRecommendationPartial
			recommendation.Summary = "Scheduling feasibility could not be proved because the simulation result was internally inconsistent."
			recommendation.Assignments = nil
			recommendation.PodsAssigned = 0
			recommendation.Blockers = append(recommendation.Blockers, NodeOptimizationRecommendationReason{
				Code: "simulation_evidence_inconsistent", Node: scenario.RemovedNodeName,
				Message: "placement was reported with a non-fit status or one or more blockers",
			})
			return recommendation
		}
		assignments, reason := completeRecommendationAssignments(scenario, podSources, podSourceCounts)
		if reason != "" {
			recommendation.Status = NodeOptimizationRecommendationPartial
			recommendation.Summary = "Scheduling feasibility could not be proved because assignment evidence was incomplete."
			recommendation.Blockers = append(recommendation.Blockers, NodeOptimizationRecommendationReason{
				Code: "assignment_evidence_incomplete", Node: scenario.RemovedNodeName, Message: reason,
			})
			return recommendation
		}

		cpuRemaining, cpuOK := checkedSubInt64(simulation.CandidateCPUCapacityMilli, simulation.TotalCPURequestMilli)
		memoryRemaining, memoryOK := checkedSubInt64(simulation.CandidateMemoryCapacityBytes, simulation.TotalMemoryRequestBytes)
		cpuPercent, cpuPercentOK := checkedHeadroomPercent(cpuRemaining, simulation.CandidateCPUCapacityMilli)
		memoryPercent, memoryPercentOK := checkedHeadroomPercent(memoryRemaining, simulation.CandidateMemoryCapacityBytes)
		podsRemaining, podsOK := checkedSubInt64(simulation.CandidatePodCapacity, int64(simulation.TotalPodCount))
		if !cpuOK || !memoryOK || !podsOK || cpuRemaining < 0 || memoryRemaining < 0 || podsRemaining < 0 ||
			!cpuPercentOK || !memoryPercentOK ||
			cpuRemaining != simulation.CPUHeadroomMilli || memoryRemaining != simulation.MemoryHeadroomBytes {
			recommendation.Status = NodeOptimizationRecommendationPartial
			recommendation.Summary = "Scheduling feasibility could not be proved because headroom evidence was inconsistent."
			recommendation.Blockers = append(recommendation.Blockers, NodeOptimizationRecommendationReason{
				Code: "headroom_evidence_incomplete", Node: scenario.RemovedNodeName,
				Message: "retained capacity, requested resources, and reported headroom do not reconcile",
			})
			return recommendation
		}

		recommendation.Status = NodeOptimizationRecommendationSimulationPassed
		recommendation.Summary = "The modeled workloads fit on the retained nodes under the modeled constraints when all modeled movable Pods are redistributed together. This is not a drain plan."
		recommendation.Assignments = assignments
		recommendation.PodsAssigned = len(assignments)
		// No usable capacity leaves the percentage undefined, not zero.
		if simulation.CandidateCPUCapacityMilli > 0 {
			recommendation.CPUHeadroomPercent = &cpuPercent
		}
		if simulation.CandidateMemoryCapacityBytes > 0 {
			recommendation.MemoryHeadroomPercent = &memoryPercent
		}
		return recommendation
	}

	if !nodeOptimizationResultIsProof(simulation) {
		recommendation.Status = NodeOptimizationRecommendationPartial
		recommendation.Summary = "The deterministic placement heuristic could not prove or reject this candidate."
		return recommendation
	}

	recommendation.Status = NodeOptimizationRecommendationBlocked
	recommendation.Summary = "Every removal candidate is proven not to fit under the modeled constraints."
	return recommendation
}

func completeRecommendationAssignments(
	scenario NodeOptimizationScenario,
	podSources map[string]string,
	podSourceCounts map[string]int,
) ([]NodeOptimizationRecommendationAssignment, string) {
	simulation := scenario.Simulation
	if simulation.CurrentNodes <= 0 || simulation.CandidateNodes <= 0 ||
		simulation.CandidateNodes >= simulation.CurrentNodes ||
		simulation.CurrentNodes-simulation.CandidateNodes != 1 {
		return nil, fmt.Sprintf(
			"node counts %d current and %d candidate do not describe an N-1 scenario",
			simulation.CurrentNodes,
			simulation.CandidateNodes,
		)
	}
	candidateNodeNames, candidateReason := normalizeUniqueNodeNames(scenario.CandidateNodeNames, false)
	if candidateReason != "" || len(candidateNodeNames) != simulation.CandidateNodes {
		return nil, fmt.Sprintf(
			"candidate node identity evidence does not reconcile with %d candidate nodes: %s",
			simulation.CandidateNodes,
			candidateReason,
		)
	}
	if scenario.RemovedNodeName == "" {
		return nil, "removed node identity is empty"
	}
	if simulation.TotalPodCount != scenario.EligiblePodCount ||
		len(scenario.movablePodKeys) != scenario.EligiblePodCount ||
		simulation.PlacedPodCount != simulation.TotalPodCount ||
		len(simulation.Placements) != simulation.TotalPodCount {
		return nil, fmt.Sprintf(
			"assignment count %d does not reconcile with %d placed, %d considered, and %d movable Pods",
			len(simulation.Placements),
			simulation.PlacedPodCount,
			simulation.TotalPodCount,
			len(scenario.movablePodKeys),
		)
	}

	candidateNodes := make(map[string]struct{}, len(candidateNodeNames))
	for _, node := range candidateNodeNames {
		if node == scenario.RemovedNodeName {
			return nil, fmt.Sprintf("removed node %q remains in candidate node evidence", scenario.RemovedNodeName)
		}
		candidateNodes[node] = struct{}{}
	}
	expectedPods := make(map[string]struct{}, len(scenario.movablePodKeys))
	for _, key := range scenario.movablePodKeys {
		if _, duplicate := expectedPods[key]; duplicate {
			return nil, fmt.Sprintf("movable Pod identity %q is duplicated", displayNamespacedKey(key))
		}
		expectedPods[key] = struct{}{}
	}
	seenPods := make(map[string]struct{}, len(simulation.Placements))
	assignments := make([]NodeOptimizationRecommendationAssignment, 0, len(simulation.Placements))
	for _, placement := range simulation.Placements {
		key := namespacedKey(placement.Namespace, placement.PodName)
		if _, duplicate := seenPods[key]; duplicate {
			return nil, fmt.Sprintf("Pod %s/%s has duplicate destination assignments", placement.Namespace, placement.PodName)
		}
		if _, expected := expectedPods[key]; !expected {
			return nil, fmt.Sprintf("Pod %s/%s is not part of the movable Pod set", placement.Namespace, placement.PodName)
		}
		seenPods[key] = struct{}{}
		delete(expectedPods, key)
		if _, valid := candidateNodes[placement.NodeName]; !valid || placement.NodeName == scenario.RemovedNodeName {
			return nil, fmt.Sprintf("Pod %s/%s has invalid destination node %q", placement.Namespace, placement.PodName, placement.NodeName)
		}
		sourceNode, found := podSources[key]
		if !found || podSourceCounts[key] != 1 {
			return nil, fmt.Sprintf(
				"Pod %s/%s appears %d times in assignment source evidence; exactly one source is required",
				placement.Namespace,
				placement.PodName,
				podSourceCounts[key],
			)
		}
		assignments = append(assignments, NodeOptimizationRecommendationAssignment{
			Namespace:       placement.Namespace,
			PodName:         placement.PodName,
			SourceNode:      sourceNode,
			DestinationNode: placement.NodeName,
		})
	}
	if len(expectedPods) != 0 {
		missing := sortedStringSetKeys(expectedPods)
		return nil, fmt.Sprintf("movable Pod %q has no destination assignment", displayNamespacedKey(missing[0]))
	}
	sort.Slice(assignments, func(i, j int) bool {
		if assignments[i].Namespace != assignments[j].Namespace {
			return assignments[i].Namespace < assignments[j].Namespace
		}
		if assignments[i].PodName != assignments[j].PodName {
			return assignments[i].PodName < assignments[j].PodName
		}
		if assignments[i].SourceNode != assignments[j].SourceNode {
			return assignments[i].SourceNode < assignments[j].SourceNode
		}
		return assignments[i].DestinationNode < assignments[j].DestinationNode
	})
	return assignments, ""
}

func nodeOptimizationMovablePodKeys(pods []corev1.Pod) []string {
	keys := make([]string, 0, len(pods))
	for _, pod := range pods {
		keys = append(keys, namespacedKey(pod.Namespace, pod.Name))
	}
	sort.Strings(keys)
	return keys
}

func nodeOptimizationPodSourceIndex(pods []corev1.Pod) (map[string]string, map[string]int) {
	counts := make(map[string]int, len(pods))
	sources := make(map[string]string, len(pods))
	for _, pod := range pods {
		key := namespacedKey(pod.Namespace, pod.Name)
		counts[key]++
		sources[key] = pod.Spec.NodeName
	}
	return sources, counts
}

func completeNodeOptimizationPoolRecommendationEvidence() NodeOptimizationRecommendationEvidence {
	return NodeOptimizationRecommendationEvidence{Complete: true}
}

func nodeOptimizationPoolRecommendationEvidence(
	poolEvidence []NodeOptimizationPoolEvidence,
) map[CostPoolKey]NodeOptimizationRecommendationEvidence {
	result := make(map[CostPoolKey]NodeOptimizationRecommendationEvidence, len(poolEvidence))
	for _, scoped := range poolEvidence {
		evidence := result[scoped.PoolKey]
		evidence.EvidenceIncomplete = evidence.EvidenceIncomplete || scoped.EvidenceIncomplete
		if scoped.Skipped {
			evidence.SkippedPoolCount = 1
		}
		evidence.UnresolvedPodCount += scoped.UnresolvedPodCount
		evidence.UnresolvedNodeCount += scoped.UnresolvedNodeCount
		evidence.DuplicatePodCount += scoped.DuplicatePodCount
		evidence.DuplicateNodeCount += scoped.DuplicateNodeCount
		evidence.UnsupportedConstraintPodCount += scoped.UnsupportedConstraintPodCount
		evidence.Warnings = append(evidence.Warnings, scoped.Warnings...)
		result[scoped.PoolKey] = evidence
	}
	for key, evidence := range result {
		sort.Strings(evidence.Warnings)
		evidence.Complete = !evidence.EvidenceIncomplete &&
			evidence.SkippedPoolCount == 0 &&
			evidence.UnresolvedPodCount == 0 &&
			evidence.UnresolvedNodeCount == 0 &&
			evidence.DuplicatePodCount == 0 &&
			evidence.DuplicateNodeCount == 0 &&
			evidence.UnsupportedConstraintPodCount == 0
		result[key] = evidence
	}
	return result
}

func nodeOptimizationRecommendationEvidence(summary NodeOptimizationSnapshotSummary) NodeOptimizationRecommendationEvidence {
	evidence := NodeOptimizationRecommendationEvidence{
		EvidenceIncomplete:            summary.EvidenceIncomplete,
		UnscopedEvidenceIncomplete:    summary.UnscopedEvidenceIncomplete,
		SkippedPoolCount:              summary.SkippedPoolCount,
		ExcludedPodCount:              summary.ExcludedPodCount,
		UnresolvedPodCount:            summary.UnresolvedPodCount,
		UnresolvedNodeCount:           summary.UnresolvedNodeCount,
		DuplicatePodCount:             summary.DuplicatePodCount,
		DuplicateNodeCount:            summary.DuplicateNodeCount,
		UnsupportedConstraintPodCount: summary.UnsupportedConstraintPodCount,
		SchedulingBlockedPodCount:     summary.SchedulingBlockedPodCount,
		Warnings:                      append([]string(nil), summary.Warnings...),
	}
	sort.Strings(evidence.Warnings)
	evidence.Complete = !summary.EvidenceIncomplete &&
		summary.UnresolvedPodCount == 0 &&
		summary.UnresolvedNodeCount == 0 &&
		summary.DuplicatePodCount == 0 &&
		summary.DuplicateNodeCount == 0 &&
		summary.UnsupportedConstraintPodCount == 0 &&
		summary.SkippedPoolCount == 0
	return evidence
}

// checkedHeadroomPercent accepts zero capacity only with zero headroom, the
// state of a fit with nothing to place and nowhere usable to place it; the
// caller then reports no percentage.
func checkedHeadroomPercent(headroom, capacity int64) (float64, bool) {
	if capacity == 0 && headroom == 0 {
		return 0, true
	}
	if headroom < 0 || capacity <= 0 || headroom > capacity {
		return 0, false
	}
	percent := (float64(headroom) / float64(capacity)) * 100
	if math.IsNaN(percent) || math.IsInf(percent, 0) || percent < 0 || percent > 100 {
		return 0, false
	}
	return percent, true
}

func normalizeVerifiedChecks(checks []NodeOptimizationVerifiedCheck) []NodeOptimizationVerifiedCheck {
	set := make(map[NodeOptimizationVerifiedCheck]struct{}, len(checks))
	for _, check := range checks {
		if check != "" {
			set[check] = struct{}{}
		}
	}
	normalized := make([]NodeOptimizationVerifiedCheck, 0, len(set))
	for check := range set {
		normalized = append(normalized, check)
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i] < normalized[j] })
	return normalized
}

func nodeOptimizationScenarioVerifiedChecks(
	pods []corev1.Pod,
	schedulingEvidenceAvailable bool,
	storageEvidenceAvailable bool,
	daemonSetCount int,
	hasStaticPods bool,
) []NodeOptimizationVerifiedCheck {
	checks := []NodeOptimizationVerifiedCheck{
		NodeOptimizationCheckCPUCapacity,
		NodeOptimizationCheckMemoryCapacity,
		NodeOptimizationCheckPodResourceRequests,
	}
	if daemonSetCount > 0 {
		checks = append(checks, NodeOptimizationCheckDaemonSetOverhead)
	}
	if schedulingEvidenceAvailable {
		checks = append(checks,
			NodeOptimizationCheckTaintsTolerations,
			NodeOptimizationCheckCordonState,
			NodeOptimizationCheckAllocatablePodLimits,
			NodeOptimizationCheckNodeReadiness,
			NodeOptimizationCheckUsableCapacity,
		)
	}
	if hasStaticPods {
		checks = append(checks, NodeOptimizationCheckStaticPods)
	}
	for _, pod := range pods {
		if len(pod.Spec.NodeSelector) > 0 {
			checks = append(checks, NodeOptimizationCheckNodeSelector)
		}
		if hasRequiredNodeAffinity(pod) {
			checks = append(checks, NodeOptimizationCheckRequiredNodeAffinity)
		}
		if hasHardTopologySpreadConstraints(pod) {
			checks = append(checks, NodeOptimizationCheckTopologySpread)
		}
		if hasRequiredPodAffinity(pod) {
			checks = append(checks, NodeOptimizationCheckRequiredPodAffinity)
		}
		if hasRequiredPodAntiAffinity(pod) {
			checks = append(checks, NodeOptimizationCheckRequiredPodAntiAffinity)
		}
		if schedulingEvidenceAvailable && podDeclaresHostPorts(pod) {
			checks = append(checks, NodeOptimizationCheckHostPorts)
		}
		if storageEvidenceAvailable && podReferencesPersistentVolumeClaim(pod) {
			checks = append(checks, NodeOptimizationCheckPersistentVolume)
		}
	}
	return normalizeVerifiedChecks(checks)
}

func recommendationCaveats(scenario NodeOptimizationScenario) []string {
	caveats := append([]string(nil), scenario.SchedulingCaveats...)
	caveats = append(caveats, scenario.Simulation.Caveats...)
	caveats = append(caveats, "read-only simulation; execution safety was not evaluated")
	sort.Strings(caveats)
	return compactSortedStrings(caveats)
}

func normalizeSimulationBlockers(
	blockers []NodeOptimizationBlocker,
	removedNode string,
) []NodeOptimizationRecommendationReason {
	reasons := make([]NodeOptimizationRecommendationReason, 0, len(blockers))
	for _, blocker := range blockers {
		reasons = append(reasons, NodeOptimizationRecommendationReason{
			Code:       recommendationReasonCode(blocker.Reason),
			Pod:        blocker.Pod,
			Node:       removedNode,
			Message:    blocker.Message,
			RawReason:  blocker.Reason,
			Shortfalls: append([]NodeOptimizationShortfall(nil), blocker.Shortfalls...),
		})
	}
	sortRecommendationReasons(reasons)
	return reasons
}

func recommendationReasonCode(raw string) string {
	switch raw {
	case "aggregate_cpu_capacity":
		return "insufficient_cpu"
	case "aggregate_memory_capacity":
		return "insufficient_memory"
	case "aggregate_pod_capacity":
		return "insufficient_pod_slots"
	case "pod_exceeds_single_node", "pod_exceeds_eligible_node_capacity":
		return "pod_exceeds_node_capacity"
	case "no_eligible_candidate_nodes":
		return "no_eligible_destination"
	case "topology_spread_constraint":
		return "topology_spread_conflict"
	case "required_pod_affinity":
		return "required_pod_affinity_unsatisfied"
	case "required_pod_anti_affinity":
		return "required_pod_anti_affinity_conflict"
	case "host_port_conflict":
		return "host_port_conflict"
	case "heuristic_placement_failed":
		return "simulation_inconclusive"
	default:
		if raw == "" {
			return "simulation_blocked"
		}
		return raw
	}
}

func recommendationEvidenceReasons(warnings []string) []NodeOptimizationRecommendationReason {
	ordered := append([]string(nil), warnings...)
	sort.Strings(ordered)
	reasons := make([]NodeOptimizationRecommendationReason, 0, len(ordered))
	for _, warning := range ordered {
		reasons = append(reasons, NodeOptimizationRecommendationReason{
			Code: recommendationEvidenceReasonCode(warning), Message: warning,
		})
	}
	return reasons
}

// nodeOptimizationStableEvidenceCodes are emitted in parentheses by the
// snapshot builder and take precedence over keyword classification.
var nodeOptimizationStableEvidenceCodes = []string{
	nodeOptimizationReasonReadinessUnknown,
	nodeOptimizationReasonPodCapacityUnknown,
	nodeOptimizationReasonStaticPodUnverified,
	nodeOptimizationReasonSchedulingEvidenceRequired,
	// Grouped constraint warnings carry their recommendation code.
	"pvc_storage_mobility_unproven",
	"unsupported_hard_scheduling_constraint",
	"incomplete_scheduling_evidence",
	"incomplete_or_unsupported_evidence",
}

func recommendationEvidenceReasonCode(warning string) string {
	for _, code := range nodeOptimizationStableEvidenceCodes {
		if strings.Contains(warning, "("+code+")") {
			return code
		}
	}
	normalized := strings.ToLower(warning)
	switch {
	case strings.Contains(normalized, "persistentvolumeclaim"),
		strings.Contains(normalized, "persistentvolume"),
		strings.Contains(normalized, "pvc"),
		strings.Contains(normalized, "csi"),
		strings.Contains(normalized, "storage"):
		return "pvc_storage_mobility_unproven"
	case strings.Contains(normalized, "unsupported"), strings.Contains(normalized, "not modeled"):
		return "unsupported_hard_scheduling_constraint"
	case strings.Contains(normalized, "missing"),
		strings.Contains(normalized, "incomplete"),
		strings.Contains(normalized, "duplicate"),
		strings.Contains(normalized, "inconsistent"),
		strings.Contains(normalized, "unresolved"):
		return "incomplete_scheduling_evidence"
	default:
		return "incomplete_or_unsupported_evidence"
	}
}

func sortRecommendationReasons(reasons []NodeOptimizationRecommendationReason) {
	sort.Slice(reasons, func(i, j int) bool {
		if reasons[i].Code != reasons[j].Code {
			return reasons[i].Code < reasons[j].Code
		}
		if reasons[i].Pod != reasons[j].Pod {
			return reasons[i].Pod < reasons[j].Pod
		}
		if reasons[i].Node != reasons[j].Node {
			return reasons[i].Node < reasons[j].Node
		}
		if reasons[i].RawReason != reasons[j].RawReason {
			return reasons[i].RawReason < reasons[j].RawReason
		}
		return reasons[i].Message < reasons[j].Message
	})
}

func nodeOptimizationNotEvaluatedList() []string {
	return append([]string(nil), nodeOptimizationNotEvaluated...)
}

func nonEmptyStrings(values ...string) []string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return kept
}

func compactSortedStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	compacted := values[:0]
	for _, value := range values {
		if value == "" || (len(compacted) > 0 && compacted[len(compacted)-1] == value) {
			continue
		}
		compacted = append(compacted, value)
	}
	return compacted
}
