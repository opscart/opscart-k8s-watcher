package analyzer

import (
	"fmt"
	"sort"
)

// nodeOptimizationBin is one retained candidate node during placement. Usage
// starts at the node's fixed load, so a bin's free capacity is what remains
// for relocated Pods.
type nodeOptimizationBin struct {
	name string
	// capacity is this node's own allocatable capacity for simulated Pods.
	capacity nodeOptimizationNodeCapacity
	usable   bool
	cpuUsed  int64
	memUsed  int64
	podsUsed int64
	// hostPorts are the reservations of relocated Pods assigned to this bin
	// in the current attempt; fixed residents' ports are applied through
	// eligibility instead.
	hostPorts []nodeOptimizationHostPort
}

// nodeOptimizationCandidateCapacity is the capacity relocated Pods can
// actually use: the free CPU, memory and Pod slots of usable retained nodes.
// A retained node is usable when it accepts new Pods (Ready, not cordoned)
// and at least one simulated Pod may be placed on it; capacity of other
// retained nodes cannot receive any simulated Pod and is excluded.
type nodeOptimizationCandidateCapacity struct {
	bins        []nodeOptimizationBin
	shape       nodeOptimizationCapacityShape
	cpuMilli    int64
	memBytes    int64
	pods        int64
	usableNodes int
}

func buildNodeOptimizationCandidateCapacity(
	input NodeOptimizationInput,
	candidateNodeNames []string,
	pods []NodeOptimizationPodInput,
) (nodeOptimizationCandidateCapacity, string, string) {
	capacity := nodeOptimizationCandidateCapacity{bins: make([]nodeOptimizationBin, len(candidateNodeNames))}
	available := 0
	for i, name := range candidateNodeNames {
		load := input.fixedLoads[name]
		capacity.bins[i] = nodeOptimizationBin{
			name:     name,
			capacity: input.nodeCapacity(name),
			cpuUsed:  load.cpuMilli,
			memUsed:  load.memBytes,
			podsUsed: load.pods,
		}
		if _, unavailable := input.unavailableNodes[name]; !unavailable {
			capacity.bins[i].usable = true
			available++
		}
	}
	markEligibleBins(capacity.bins, pods, available)
	capacity.shape = buildNodeOptimizationCapacityShape(capacity.bins)

	for _, bin := range capacity.bins {
		if !bin.usable {
			continue
		}
		capacity.usableNodes++
		var ok bool
		if capacity.cpuMilli, ok = checkedAddInt64(capacity.cpuMilli, freeCapacity(bin.capacity.cpuMilli, bin.cpuUsed)); !ok {
			return capacity, "candidate_cpu_capacity_overflow", "candidate CPU capacity exceeds the int64 representable range"
		}
		if capacity.memBytes, ok = checkedAddInt64(capacity.memBytes, freeCapacity(bin.capacity.memBytes, bin.memUsed)); !ok {
			return capacity, "candidate_memory_capacity_overflow", "candidate memory capacity exceeds the int64 representable range"
		}
		if capacity.pods, ok = checkedAddInt64(capacity.pods, freeCapacity(bin.capacity.pods, bin.podsUsed)); !ok {
			return capacity, "candidate_pod_capacity_overflow", "candidate Pod capacity exceeds the int64 representable range"
		}
	}
	return capacity, "", ""
}

// markEligibleBins keeps usable only the available bins that at least one Pod
// is eligible for. With no Pods, every available bin stays usable. Bins and
// eligible names are both sorted, and the scan stops once every available bin
// is covered, which the first unrestricted Pod normally does.
func markEligibleBins(bins []nodeOptimizationBin, pods []NodeOptimizationPodInput, available int) {
	if len(pods) == 0 || available == 0 {
		return
	}
	covered := make([]bool, len(bins))
	coveredCount := 0
	for _, pod := range pods {
		if pod.EligibleNodeNames == nil {
			return
		}
		cursor := 0
		for i := range bins {
			for cursor < len(pod.EligibleNodeNames) && pod.EligibleNodeNames[cursor] < bins[i].name {
				cursor++
			}
			if cursor == len(pod.EligibleNodeNames) {
				break
			}
			if pod.EligibleNodeNames[cursor] == bins[i].name && bins[i].usable && !covered[i] {
				covered[i] = true
				coveredCount++
			}
		}
		if coveredCount == available {
			return
		}
	}
	for i := range bins {
		if !covered[i] {
			bins[i].usable = false
		}
	}
}

// freeCapacity never goes negative: a node whose fixed load already exceeds
// its allocatable capacity has nothing left for relocated Pods.
func freeCapacity(allocatable, used int64) int64 {
	if used >= allocatable {
		return 0
	}
	return allocatable - used
}

// nodeOptimizationPodMustMove reports whether removing the candidate forces
// the Pod to move. Constraints that only restrict where a Pod may go prove
// impossibility only for such Pods: a Pod on a retained node may stay where it
// is even when the full repack finds no destination for it. Direct simulator
// callers have no removed node, so every Pod must be placed.
func nodeOptimizationPodMustMove(input NodeOptimizationInput, pod NodeOptimizationPodInput) bool {
	return input.removedNodeName == "" || pod.sourceNodeName == input.removedNodeName
}

// stayingDemand is the demand of Pods that sit on retained nodes outside the
// usable capacity. A full repack must relocate them, but draining the
// candidate would leave them in place, so an aggregate shortfall proves the
// candidate infeasible only after their demand is set aside.
func stayingDemand(pods []NodeOptimizationPodInput, bins []nodeOptimizationBin, input NodeOptimizationInput) (int64, int64, int64, bool) {
	unusable := make(map[string]struct{})
	for _, bin := range bins {
		if !bin.usable {
			unusable[bin.name] = struct{}{}
		}
	}
	var cpu, mem, count int64
	if len(unusable) == 0 {
		return 0, 0, 0, true
	}
	for _, pod := range pods {
		if nodeOptimizationPodMustMove(input, pod) {
			continue
		}
		if _, stays := unusable[pod.sourceNodeName]; !stays {
			continue
		}
		var cpuOK, memOK, countOK bool
		cpu, cpuOK = checkedAddInt64(cpu, pod.CPURequestMilli)
		mem, memOK = checkedAddInt64(mem, pod.MemoryRequestBytes)
		count, countOK = checkedAddInt64(count, 1)
		if !cpuOK || !memOK || !countOK {
			return 0, 0, 0, false
		}
	}
	return cpu, mem, count, true
}

// aggregateCapacityBlockers compares total demand with usable capacity.
// Proven shortfalls remain after staying demand is set aside; the others show
// that the full repack cannot fit but do not prove the candidate infeasible.
func aggregateCapacityBlockers(
	result NodeOptimizationResult,
	pods []NodeOptimizationPodInput,
	capacity nodeOptimizationCandidateCapacity,
	input NodeOptimizationInput,
) (proven, unproven []NodeOptimizationBlocker, invalid string) {
	stayingCPU, stayingMem, stayingPods, ok := stayingDemand(pods, capacity.bins, input)
	if !ok {
		return nil, nil, "staying Pod demand exceeds the int64 representable range"
	}
	check := func(reason, resource, shortfallResource string, total, staying, available int64, unit string) {
		if total <= available {
			return
		}
		blocker := NodeOptimizationBlocker{
			Reason: reason,
			Message: fmt.Sprintf(
				"pod %s requests total %d%s but usable candidate capacity is %d%s on %d of %d retained nodes",
				resource, total, unit, available, unit, capacity.usableNodes, len(capacity.bins),
			),
			Shortfalls: []NodeOptimizationShortfall{{
				Resource: shortfallResource, Requested: total, Available: available, Staying: staying, Amount: total - available,
			}},
		}
		if total-staying > available {
			proven = append(proven, blocker)
			return
		}
		blocker.Message += fmt.Sprintf(
			"; %d%s of that demand runs on retained nodes outside usable capacity and could stay there, so this does not prove the candidate infeasible",
			staying, unit,
		)
		unproven = append(unproven, blocker)
	}
	check("aggregate_cpu_capacity", "CPU", "cpu_milli", result.TotalCPURequestMilli, stayingCPU, capacity.cpuMilli, "m")
	check("aggregate_memory_capacity", "memory", "memory_bytes", result.TotalMemoryRequestBytes, stayingMem, capacity.memBytes, " bytes")
	check("aggregate_pod_capacity", "count", "pods", int64(len(pods)), stayingPods, capacity.pods, " Pods")
	return proven, unproven, ""
}

// eligibleCapacityBlocker proves a candidate infeasible when a Pod that must
// move fits on none of its eligible usable nodes, each with its own capacity
// and fixed load. When every node is empty and the same, each usable node
// offers what the single-node check already covered.
func eligibleCapacityBlocker(
	pods []NodeOptimizationPodInput,
	capacity nodeOptimizationCandidateCapacity,
	input NodeOptimizationInput,
	meter *nodeOptimizationWorkMeter,
) (*NodeOptimizationBlocker, bool) {
	if len(input.fixedLoads) == 0 && capacity.shape.uniform {
		return nil, true
	}
	for _, pod := range pods {
		if !nodeOptimizationPodMustMove(input, pod) {
			continue
		}
		if !meter.charge(int64(len(capacity.bins))) {
			return nil, false
		}
		fits := false
		for _, bin := range capacity.bins {
			if !bin.usable || !podEligibleOnBin(pod, bin.name) {
				continue
			}
			if freeCapacity(bin.capacity.cpuMilli, bin.cpuUsed) >= pod.CPURequestMilli &&
				freeCapacity(bin.capacity.memBytes, bin.memUsed) >= pod.MemoryRequestBytes &&
				freeCapacity(bin.capacity.pods, bin.podsUsed) >= 1 {
				fits = true
				break
			}
		}
		if !fits {
			return &NodeOptimizationBlocker{
				Reason: "pod_exceeds_eligible_node_capacity",
				Pod:    podDisplayName(pod),
				Message: fmt.Sprintf(
					"pod requires %dm CPU and %d bytes memory; no eligible usable retained node has that much free after its own allocatable capacity and fixed static Pod load",
					pod.CPURequestMilli,
					pod.MemoryRequestBytes,
				),
			}, true
		}
	}
	return nil, true
}

func podEligibleOnBin(pod NodeOptimizationPodInput, name string) bool {
	if pod.EligibleNodeNames == nil {
		return true
	}
	i := sort.SearchStrings(pod.EligibleNodeNames, name)
	return i < len(pod.EligibleNodeNames) && pod.EligibleNodeNames[i] == name
}

// nodeOptimizationResultIsProof reports whether a non-fit result proves the
// removal infeasible under the modeled constraints. Only aggregate capacity,
// single-Pod size and eligibility proofs qualify; a failed greedy attempt,
// including one that stopped on affinity, anti-affinity or topology spread,
// never does.
func nodeOptimizationResultIsProof(result NodeOptimizationResult) bool {
	switch result.Status {
	case NodeOptimizationBlockedAggregate, NodeOptimizationBlockedPodSize, NodeOptimizationBlockedEligibility:
		return true
	default:
		return false
	}
}
