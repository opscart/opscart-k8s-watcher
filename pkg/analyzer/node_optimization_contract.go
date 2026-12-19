package analyzer

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// This file derives the structured evidence contract of a recommendation:
// classification, proof, candidate coverage, check outcomes and disclosures.
// It only reorganizes evidence the simulation already produced; it never runs
// placement work of its own.

func nodeOptimizationSimulationModel(snapshot NodeOptimizationSnapshotMetadata) NodeOptimizationSimulationModel {
	return NodeOptimizationSimulationModel{
		Algorithm:                      NodeOptimizationAlgorithm,
		AlgorithmVersion:               NodeOptimizationAlgorithmVersion,
		Mode:                           NodeOptimizationModeFullPoolConsolidation,
		RedistributesRetainedWorkloads: true,
		PredictsDrain:                  false,
		Snapshot:                       snapshot,
	}
}

// applyNodeOptimizationScenarioContract adds the structured contract to a
// recommendation whose Status was already decided from its scenario.
func applyNodeOptimizationScenarioContract(
	recommendation *NodeOptimizationRecommendation,
	scenario NodeOptimizationScenario,
	partialEvidence bool,
) {
	simulation := scenario.Simulation
	recommendation.PoolID = NodeOptimizationPoolID(scenario.PoolKey)
	recommendation.CandidateOutcomes = append([]NodeOptimizationCandidateOutcome(nil), scenario.CandidateOutcomes...)
	recommendation.EvaluatedCandidateCount = scenario.Work.CandidatesEvaluated
	recommendation.TotalCandidateCount = scenario.Work.CandidateCount
	recommendation.BudgetExhausted = scenario.Work.BudgetExceeded
	recommendation.PodSlotsRequested = int64(simulation.TotalPodCount)
	recommendation.FixedOverhead = scenario.FixedOverhead
	recommendation.Disclosure = scenario.Disclosure
	recommendation.Disclosure.StaticPods = append([]string(nil), scenario.Disclosure.StaticPods...)
	recommendation.Disclosure.UnavailableRetainedNodes = append([]string(nil), scenario.Disclosure.UnavailableRetainedNodes...)
	if nodeOptimizationCapacityEvaluated(simulation.Status) {
		if headroom, ok := checkedSubInt64(simulation.CandidatePodCapacity, int64(simulation.TotalPodCount)); ok {
			recommendation.PodSlotHeadroom = &headroom
		}
	}

	switch recommendation.Status {
	case NodeOptimizationRecommendationSimulationPassed:
		recommendation.Classification = NodeOptimizationClassificationFeasible
		recommendation.ProofKind = NodeOptimizationProofAssignment
		recommendation.ProofScope = NodeOptimizationProofScopeCandidate
	case NodeOptimizationRecommendationBlocked:
		// A pool is BLOCKED only when every candidate carries a proof; the
		// reported proof is the selected candidate's.
		recommendation.Classification = NodeOptimizationClassificationBlocked
		var reason string
		if len(simulation.Blockers) > 0 {
			reason = simulation.Blockers[0].Reason
		}
		recommendation.ProofKind = nodeOptimizationProofKind(simulation.Status, reason)
		recommendation.ProofScope = NodeOptimizationProofScopeAllCandidates
	default:
		if partialEvidence || simulation.Status == NodeOptimizationInvalidInput || simulation.PlacementFound {
			recommendation.Classification = NodeOptimizationClassificationInsufficientEvidence
			// Untrusted evidence makes every evaluated outcome untrusted too.
			for i := range recommendation.CandidateOutcomes {
				if recommendation.CandidateOutcomes[i].Evaluated {
					recommendation.CandidateOutcomes[i].Classification = NodeOptimizationClassificationInsufficientEvidence
					recommendation.CandidateOutcomes[i].ProofKind = ""
				}
			}
		} else {
			recommendation.Classification = NodeOptimizationClassificationInconclusive
		}
	}

	recommendation.CheckResults = nodeOptimizationCheckResults(recommendation.VerifiedChecks, recommendation.Classification, recommendation.Blockers)
	recommendation.VerifiedChecks = nodeOptimizationPassedChecks(recommendation.CheckResults)
	recommendation.Caveats = append(recommendation.Caveats, nodeOptimizationDisclosureCaveats(scenario.RemovedNodeName, recommendation.Disclosure)...)
	sort.Strings(recommendation.Caveats)
	recommendation.Caveats = compactSortedStrings(recommendation.Caveats)
}

// nodeOptimizationCapacityEvaluated reports whether a result carries computed
// usable capacity; budget-exceeded and invalid results do not.
func nodeOptimizationCapacityEvaluated(status NodeOptimizationStatus) bool {
	switch status {
	case NodeOptimizationFit, NodeOptimizationBlockedAggregate, NodeOptimizationBlockedPodSize,
		NodeOptimizationBlockedEligibility, NodeOptimizationPlacementNotFound:
		return true
	default:
		return false
	}
}

// nodeOptimizationBlockerChecks attributes a raw blocker to the check it
// failed. Eligibility and heuristic failures span several checks and are not
// attributed to any one of them.
var nodeOptimizationBlockerChecks = map[string]NodeOptimizationVerifiedCheck{
	"aggregate_cpu_capacity":             NodeOptimizationCheckCPUCapacity,
	"aggregate_memory_capacity":          NodeOptimizationCheckMemoryCapacity,
	"aggregate_pod_capacity":             NodeOptimizationCheckAllocatablePodLimits,
	"pod_exceeds_single_node":            NodeOptimizationCheckUsableCapacity,
	"pod_exceeds_eligible_node_capacity": NodeOptimizationCheckUsableCapacity,
	"topology_spread_constraint":         NodeOptimizationCheckTopologySpread,
	"required_pod_affinity":              NodeOptimizationCheckRequiredPodAffinity,
	"required_pod_anti_affinity":         NodeOptimizationCheckRequiredPodAntiAffinity,
	"host_port_conflict":                 NodeOptimizationCheckHostPorts,
}

// nodeOptimizationCheckResults gives every applicable check an outcome. Only
// a feasible result passes checks: without a complete assignment, a check that
// did not block was not verified either.
func nodeOptimizationCheckResults(
	applicable []NodeOptimizationVerifiedCheck,
	classification NodeOptimizationClassification,
	blockers []NodeOptimizationRecommendationReason,
) []NodeOptimizationCheckResult {
	unsupported := false
	blocked := make(map[NodeOptimizationVerifiedCheck]struct{})
	for _, blocker := range blockers {
		if blocker.Code == "unsupported_hard_scheduling_constraint" {
			unsupported = true
		}
		if check, ok := nodeOptimizationBlockerChecks[blocker.RawReason]; ok {
			blocked[check] = struct{}{}
		}
	}

	defaultOutcome := NodeOptimizationCheckNotEvaluated
	semantics := NodeOptimizationCheckPassed
	switch classification {
	case NodeOptimizationClassificationFeasible:
		defaultOutcome = NodeOptimizationCheckPassed
	case NodeOptimizationClassificationBlocked, NodeOptimizationClassificationInconclusive:
	case NodeOptimizationClassificationInsufficientEvidence:
		defaultOutcome = NodeOptimizationCheckInsufficientEvidence
		semantics = NodeOptimizationCheckInsufficientEvidence
		if unsupported {
			semantics = NodeOptimizationCheckUnsupported
		}
		blocked = nil
	default:
		semantics = NodeOptimizationCheckNotEvaluated
		blocked = nil
	}

	outcomes := map[NodeOptimizationVerifiedCheck]NodeOptimizationCheckOutcome{
		NodeOptimizationCheckSupportedSemantics: semantics,
	}
	for _, check := range applicable {
		outcomes[check] = defaultOutcome
	}
	for check := range blocked {
		outcomes[check] = NodeOptimizationCheckBlocked
	}
	results := make([]NodeOptimizationCheckResult, 0, len(outcomes))
	for check, outcome := range outcomes {
		results = append(results, NodeOptimizationCheckResult{Check: check, Outcome: outcome})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Check < results[j].Check })
	return results
}

// nodeOptimizationPassedChecks is the VerifiedChecks view: checks that passed,
// excluding the semantics check, which is reported only in CheckResults.
func nodeOptimizationPassedChecks(results []NodeOptimizationCheckResult) []NodeOptimizationVerifiedCheck {
	passed := make([]NodeOptimizationVerifiedCheck, 0, len(results))
	for _, result := range results {
		if result.Outcome == NodeOptimizationCheckPassed && result.Check != NodeOptimizationCheckSupportedSemantics {
			passed = append(passed, result.Check)
		}
	}
	return passed
}

// nodeOptimizationDisclosureCaveats states operational facts about the
// selected candidate without changing its placement classification.
func nodeOptimizationDisclosureCaveats(candidate string, disclosure NodeOptimizationCandidateDisclosure) []string {
	var caveats []string
	if disclosure.CandidateUnavailable {
		caveats = append(caveats, fmt.Sprintf(
			"removal candidate %s already does not accept new Pods (%s); removing it is not a healthy-node consolidation",
			candidate, nodeOptimizationAvailabilityText(disclosure.CandidateReadiness, disclosure.CandidateUnschedulable),
		))
	}
	if len(disclosure.StaticPods) > 0 {
		caveats = append(caveats, fmt.Sprintf(
			"%d static Pod(s) on removal candidate %s are not rescheduled and stop when the node is removed: %s",
			len(disclosure.StaticPods), candidate, strings.Join(disclosure.StaticPods, ", "),
		))
	}
	if len(disclosure.UnavailableRetainedNodes) > 0 {
		caveats = append(caveats, fmt.Sprintf(
			"%d retained node(s) not accepting new Pods were excluded from usable capacity: %s",
			len(disclosure.UnavailableRetainedNodes), strings.Join(disclosure.UnavailableRetainedNodes, ", "),
		))
	}
	return caveats
}

func nodeOptimizationAvailabilityText(readiness corev1.ConditionStatus, unschedulable bool) string {
	var parts []string
	switch readiness {
	case corev1.ConditionTrue:
	case "":
		parts = append(parts, "readiness unknown")
	default:
		parts = append(parts, "Ready="+string(readiness))
	}
	if unschedulable {
		parts = append(parts, "cordoned")
	}
	return strings.Join(parts, ", ")
}

// skippedPoolCandidateOutcomes reports every node of a pool skipped for
// evidence as a candidate that was not evaluated.
func skippedPoolCandidateOutcomes(nodeNames []string) []NodeOptimizationCandidateOutcome {
	if len(nodeNames) == 0 {
		return nil
	}
	outcomes := make([]NodeOptimizationCandidateOutcome, 0, len(nodeNames))
	for _, name := range nodeNames {
		outcomes = append(outcomes, NodeOptimizationCandidateOutcome{
			Node:               name,
			Classification:     NodeOptimizationClassificationNotEvaluated,
			NotEvaluatedReason: NodeOptimizationNotEvaluatedInsufficientEvidence,
		})
	}
	return outcomes
}

// singleNodePoolRecommendation reports a pool whose only node cannot be
// removed without removing the pool.
func singleNodePoolRecommendation(
	pool NodeOptimizationSingleNodePool,
	evidence NodeOptimizationRecommendationEvidence,
	snapshotEvidence NodeOptimizationRecommendationEvidence,
) NodeOptimizationRecommendation {
	return NodeOptimizationRecommendation{
		Status:           NodeOptimizationRecommendationObservation,
		Classification:   NodeOptimizationClassificationNoApplicableCandidate,
		Summary:          fmt.Sprintf("This pool has one node (%s); removing it would remove the pool, so no N-1 candidate applies.", pool.NodeName),
		PoolKey:          pool.PoolKey,
		PoolID:           NodeOptimizationPoolID(pool.PoolKey),
		CurrentNodeCount: 1,
		CheckResults: []NodeOptimizationCheckResult{{
			Check: NodeOptimizationCheckSupportedSemantics, Outcome: NodeOptimizationCheckNotEvaluated,
		}},
		NotEvaluated:     nodeOptimizationNotEvaluatedList(),
		Evidence:         evidence,
		SnapshotEvidence: snapshotEvidence,
	}
}
