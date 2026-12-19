package analyzer

import "sort"

// This file computes the resource capacity facts of a pool whose placement
// simulation could not run because of unmodeled constraints. It is resource
// arithmetic only: requests against usable capacity, with no placement,
// eligibility or constraint evaluation. Its result never changes a pool's
// classification and is never a workload assignment.

// NodeOptimizationCapacityObservation is a resource-only view of one pool.
//
// Usable capacity of a node is its allocatable CPU, memory or Pod slots minus
// the DaemonSet and static Pods observed on it, never below zero, and only
// for nodes that accept new Pods (Ready and not cordoned). Whether an
// individual Pod may use a node is not evaluated. Requested is the effective
// requests of the pool's other Pods, all of which the full-pool
// consolidation model would redistribute.
type NodeOptimizationCapacityObservation struct {
	NodeCount          int
	AvailableNodeCount int
	WorkloadPodCount   int
	CPU                NodeOptimizationCapacityMetric
	Memory             NodeOptimizationCapacityMetric
	PodSlots           NodeOptimizationCapacityMetric
	// FixedOverhead is the observed DaemonSet and static Pod load summed over
	// every pool node. Known is false when a sum overflowed.
	FixedOverhead NodeOptimizationObservedOverhead
	// Candidates has one entry per pool node, in name order, when the pool
	// has at least two nodes.
	Candidates []NodeOptimizationCapacityCandidate
	// NodeAllocatable is the range of the nodes' own allocatable resources.
	NodeAllocatable NodeOptimizationNodeAllocatable
}

// NodeOptimizationCapacityMetric is one resource. When Known is false the
// values are zero and OmittedReason says why the metric is not reported.
type NodeOptimizationCapacityMetric struct {
	Known         bool
	OmittedReason string
	Requested     int64
	// Usable is the usable capacity of every available pool node.
	Usable int64
}

// NodeOptimizationObservedOverhead is fixed load observed in the pool.
type NodeOptimizationObservedOverhead struct {
	Known             bool
	DaemonSetPodCount int64
	DaemonSetCPUMilli int64
	DaemonSetMemBytes int64
	StaticPodCount    int64
	StaticCPUMilli    int64
	StaticMemBytes    int64
}

// NodeOptimizationCapacityCandidate is the resource arithmetic for removing
// one node: the usable capacity of the remaining available nodes and what
// is left after every workload request, which is negative when requests
// exceed it. Fields of a metric that is not Known are zero.
type NodeOptimizationCapacityCandidate struct {
	RemovedNode          string
	RetainedCPUMilli     int64
	RetainedMemoryBytes  int64
	RetainedPodSlots     int64
	RemainingCPUMilli    int64
	RemainingMemoryBytes int64
	RemainingPodSlots    int64
}

// nodeOptimizationCapacityNode is one pool node's capacity inputs.
type nodeOptimizationCapacityNode struct {
	name      string
	available bool
	cpuMilli  int64
	memBytes  int64
	// pods is allocatable Pod slots; podsReason is set when unknown.
	pods       int64
	podsReason string
	daemon     nodeOptimizationNodeLoad
	static     nodeOptimizationNodeLoad
}

const (
	capacityOmittedOverflow       = "the sum exceeds the int64 representable range"
	capacityOmittedPodSlotUnknown = "allocatable Pod count is unknown for at least one node"
)

func buildNodeOptimizationCapacityObservation(
	nodes []nodeOptimizationCapacityNode,
	demand nodeOptimizationNodeLoad,
	loadsValid bool,
) NodeOptimizationCapacityObservation {
	sorted := append([]nodeOptimizationCapacityNode(nil), nodes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
	observation := NodeOptimizationCapacityObservation{
		NodeCount: len(sorted), WorkloadPodCount: int(demand.pods),
		NodeAllocatable: nodeOptimizationNodeAllocatableRange(sorted),
	}

	type resource struct {
		metric      *NodeOptimizationCapacityMetric
		allocatable func(nodeOptimizationCapacityNode) (int64, string)
		fixed       func(nodeOptimizationCapacityNode) (int64, bool)
		requested   int64
		perNode     []int64
	}
	resources := []*resource{
		{metric: &observation.CPU, requested: demand.cpuMilli,
			allocatable: func(n nodeOptimizationCapacityNode) (int64, string) { return n.cpuMilli, "" },
			fixed: func(n nodeOptimizationCapacityNode) (int64, bool) {
				return checkedAddInt64(n.daemon.cpuMilli, n.static.cpuMilli)
			}},
		{metric: &observation.Memory, requested: demand.memBytes,
			allocatable: func(n nodeOptimizationCapacityNode) (int64, string) { return n.memBytes, "" },
			fixed: func(n nodeOptimizationCapacityNode) (int64, bool) {
				return checkedAddInt64(n.daemon.memBytes, n.static.memBytes)
			}},
		{metric: &observation.PodSlots, requested: demand.pods,
			allocatable: func(n nodeOptimizationCapacityNode) (int64, string) { return n.pods, n.podsReason },
			fixed: func(n nodeOptimizationCapacityNode) (int64, bool) {
				return checkedAddInt64(n.daemon.pods, n.static.pods)
			}},
	}
	for _, node := range sorted {
		if node.available {
			observation.AvailableNodeCount++
		}
	}
	for _, r := range resources {
		if !loadsValid {
			r.metric.OmittedReason = "observed Pod requests: " + capacityOmittedOverflow
			continue
		}
		r.perNode = make([]int64, len(sorted))
		usable, ok, reason := int64(0), true, ""
		for i, node := range sorted {
			allocatable, unknown := r.allocatable(node)
			if unknown != "" {
				ok, reason = false, capacityOmittedPodSlotUnknown
				break
			}
			fixed, fixedOK := r.fixed(node)
			if !fixedOK {
				ok, reason = false, "fixed overhead: "+capacityOmittedOverflow
				break
			}
			if !node.available {
				continue
			}
			r.perNode[i] = freeCapacity(allocatable, fixed)
			if usable, ok = checkedAddInt64(usable, r.perNode[i]); !ok {
				reason = "usable capacity: " + capacityOmittedOverflow
				break
			}
		}
		if !ok {
			r.metric.OmittedReason = reason
			r.perNode = nil
			continue
		}
		r.metric.Known, r.metric.Requested, r.metric.Usable = true, r.requested, usable
	}

	observation.FixedOverhead = observedOverhead(sorted)
	if len(sorted) < 2 {
		return observation
	}
	for i, node := range sorted {
		candidate := NodeOptimizationCapacityCandidate{RemovedNode: node.name}
		targets := [][2]*int64{
			{&candidate.RetainedCPUMilli, &candidate.RemainingCPUMilli},
			{&candidate.RetainedMemoryBytes, &candidate.RemainingMemoryBytes},
			{&candidate.RetainedPodSlots, &candidate.RemainingPodSlots},
		}
		for j, r := range resources {
			if !r.metric.Known {
				continue
			}
			// Usable already fit in int64, so removing one node's
			// non-negative share and subtracting a non-negative request
			// cannot overflow.
			retained := r.metric.Usable - r.perNode[i]
			*targets[j][0] = retained
			*targets[j][1] = retained - r.requested
		}
		observation.Candidates = append(observation.Candidates, candidate)
	}
	return observation
}

func observedOverhead(nodes []nodeOptimizationCapacityNode) NodeOptimizationObservedOverhead {
	overhead := NodeOptimizationObservedOverhead{}
	ok := true
	add := func(total *int64, value int64) {
		var valid bool
		*total, valid = checkedAddInt64(*total, value)
		ok = ok && valid
	}
	for _, node := range nodes {
		add(&overhead.DaemonSetPodCount, node.daemon.pods)
		add(&overhead.DaemonSetCPUMilli, node.daemon.cpuMilli)
		add(&overhead.DaemonSetMemBytes, node.daemon.memBytes)
		add(&overhead.StaticPodCount, node.static.pods)
		add(&overhead.StaticCPUMilli, node.static.cpuMilli)
		add(&overhead.StaticMemBytes, node.static.memBytes)
	}
	if !ok {
		return NodeOptimizationObservedOverhead{}
	}
	overhead.Known = true
	return overhead
}

// nodeOptimizationCapacityNodes joins a pool's scheduling evidence with the
// per-node capacity and observed fixed load collected from the snapshot.
func nodeOptimizationCapacityNodes(
	nodes []NodeOptimizationSchedulingNode,
	cpuMilli, memBytes map[string]int64,
	daemonLoads, staticLoads map[string]nodeOptimizationNodeLoad,
) []nodeOptimizationCapacityNode {
	result := make([]nodeOptimizationCapacityNode, 0, len(nodes))
	for _, node := range nodes {
		result = append(result, nodeOptimizationCapacityNode{
			name:       node.Name,
			available:  node.acceptsNewPods(),
			cpuMilli:   cpuMilli[node.Name],
			memBytes:   memBytes[node.Name],
			pods:       node.PodCapacity,
			podsReason: node.PodCapacityReason,
			daemon:     daemonLoads[node.Name],
			static:     staticLoads[node.Name],
		})
	}
	return result
}
