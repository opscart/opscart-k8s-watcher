package analyzer

import (
	"fmt"
	"sort"
)

// Nodes of one canonical pool share an instance type but not necessarily
// their allocatable resources: kubelets reserve slightly different amounts
// of memory, and operators may configure CPU, memory or Pod limits per node.
// The simulation therefore gives every retained node its own capacity, read
// from that node's Status.Allocatable, and never substitutes a
// representative, average, minimum or maximum node.

// nodeOptimizationNodeCapacity is what one node offers the simulated Pods:
// its allocatable CPU, memory and Pod slots less the DaemonSet Pods that stay
// on it. Static Pods are subtracted later, as the node's fixed load.
type nodeOptimizationNodeCapacity struct {
	cpuMilli int64
	memBytes int64
	pods     int64
}

// holds reports whether the Pod's requests fit an otherwise empty node.
func (c nodeOptimizationNodeCapacity) holds(pod NodeOptimizationPodInput) bool {
	return pod.CPURequestMilli <= c.cpuMilli && pod.MemoryRequestBytes <= c.memBytes
}

// nodeCapacity is the capacity of a candidate node: its own entry when the
// snapshot pipeline supplied per-node capacity, otherwise the uniform
// per-node fields of a direct simulator caller.
func (input NodeOptimizationInput) nodeCapacity(name string) nodeOptimizationNodeCapacity {
	if input.nodeCapacities != nil {
		return input.nodeCapacities[name]
	}
	return nodeOptimizationNodeCapacity{
		cpuMilli: input.NodeCPUCapacityMilli,
		memBytes: input.NodeMemoryCapacityBytes,
		pods:     input.NodePodCapacity,
	}
}

// validateNodeCapacities requires a positive capacity for every candidate.
// Missing or non-positive evidence is invalid input, never an empty node.
func validateNodeCapacities(input NodeOptimizationInput, names []string, explicit bool) (string, string) {
	if !explicit {
		return "candidate_node_identity", "per-node capacity requires candidate node identities"
	}
	for _, name := range names {
		capacity, ok := input.nodeCapacities[name]
		switch {
		case !ok:
			return "node_capacity", fmt.Sprintf("candidate node %s has no capacity evidence", name)
		case capacity.cpuMilli <= 0:
			return "node_cpu_capacity", fmt.Sprintf("candidate node %s CPU capacity must be greater than zero", name)
		case capacity.memBytes <= 0:
			return "node_memory_capacity", fmt.Sprintf("candidate node %s memory capacity must be greater than zero", name)
		case capacity.pods <= 0:
			return "node_pod_capacity", fmt.Sprintf("candidate node %s allocatable Pod count must be greater than zero", name)
		}
	}
	return "", ""
}

// nodeOptimizationCapacityShape summarizes the candidates' own capacities.
// largest holds the largest value of each resource separately; it can
// describe no real node and is used only to order Pods and to report how far
// a Pod exceeds every node. frontier holds the nodes not dominated in both
// CPU and memory, which is all a single-node fit check needs to consult.
type nodeOptimizationCapacityShape struct {
	uniform  bool
	largest  nodeOptimizationNodeCapacity
	frontier []nodeOptimizationNodeCapacity
}

func buildNodeOptimizationCapacityShape(bins []nodeOptimizationBin) nodeOptimizationCapacityShape {
	shape := nodeOptimizationCapacityShape{uniform: true}
	if len(bins) == 0 {
		return shape
	}
	capacities := make([]nodeOptimizationNodeCapacity, len(bins))
	for i, bin := range bins {
		capacities[i] = bin.capacity
		if bin.capacity != bins[0].capacity {
			shape.uniform = false
		}
		shape.largest.cpuMilli = maxInt64(shape.largest.cpuMilli, bin.capacity.cpuMilli)
		shape.largest.memBytes = maxInt64(shape.largest.memBytes, bin.capacity.memBytes)
		shape.largest.pods = maxInt64(shape.largest.pods, bin.capacity.pods)
	}
	sort.Slice(capacities, func(i, j int) bool {
		if capacities[i].cpuMilli != capacities[j].cpuMilli {
			return capacities[i].cpuMilli > capacities[j].cpuMilli
		}
		return capacities[i].memBytes > capacities[j].memBytes
	})
	for _, capacity := range capacities {
		if len(shape.frontier) == 0 || capacity.memBytes > shape.frontier[len(shape.frontier)-1].memBytes {
			shape.frontier = append(shape.frontier, capacity)
		}
	}
	return shape
}

// fitsSomeNode reports whether any one candidate could hold the Pod alone.
func (shape nodeOptimizationCapacityShape) fitsSomeNode(pod NodeOptimizationPodInput) bool {
	for _, capacity := range shape.frontier {
		if capacity.holds(pod) {
			return true
		}
	}
	return false
}

// oversizedPodBlocker proves a candidate infeasible when a Pod's requests
// exceed what every retained node offers even when empty: no placement of
// any kind can hold it. With per-node capacity the Pod is compared with each
// node in turn, so a Pod that fits only the largest node is not oversized
// while that node is retained. Heterogeneous checks are charged to meter.
func oversizedPodBlocker(
	pods []NodeOptimizationPodInput,
	shape nodeOptimizationCapacityShape,
	meter *nodeOptimizationWorkMeter,
) (*NodeOptimizationBlocker, bool) {
	if !shape.uniform && !meter.charge(int64(len(pods))*int64(len(shape.frontier))) {
		return nil, false
	}
	for _, pod := range pods {
		if shape.fitsSomeNode(pod) {
			continue
		}
		largest := shape.largest
		var shortfalls []NodeOptimizationShortfall
		if pod.CPURequestMilli > largest.cpuMilli {
			shortfalls = append(shortfalls, NodeOptimizationShortfall{
				Resource: "cpu_milli", Requested: pod.CPURequestMilli, Available: largest.cpuMilli,
				Amount: pod.CPURequestMilli - largest.cpuMilli,
			})
		}
		if pod.MemoryRequestBytes > largest.memBytes {
			shortfalls = append(shortfalls, NodeOptimizationShortfall{
				Resource: "memory_bytes", Requested: pod.MemoryRequestBytes, Available: largest.memBytes,
				Amount: pod.MemoryRequestBytes - largest.memBytes,
			})
		}
		message := fmt.Sprintf(
			"pod requires %dm CPU and %d bytes memory; one candidate node provides %dm CPU and %d bytes memory",
			pod.CPURequestMilli, pod.MemoryRequestBytes, largest.cpuMilli, largest.memBytes,
		)
		if !shape.uniform {
			message = fmt.Sprintf(
				"pod requires %dm CPU and %d bytes memory; no retained candidate node provides both (the largest offer %dm CPU and %d bytes memory)",
				pod.CPURequestMilli, pod.MemoryRequestBytes, largest.cpuMilli, largest.memBytes,
			)
		}
		return &NodeOptimizationBlocker{
			Reason:     "pod_exceeds_single_node",
			Pod:        podDisplayName(pod),
			Shortfalls: shortfalls,
			Message:    message,
		}, true
	}
	return nil, true
}

// poolNodeCapacities gives each pool node its allocatable CPU, memory and Pod
// slots less the DaemonSet Pods observed on every node of the pool. A node
// left with no positive capacity contradicts the DaemonSet Pods running on
// it, so the pool is skipped rather than simulated with an empty node.
// Nodes are checked in name order so the reported node is deterministic.
func poolNodeCapacities(
	pool string,
	nodes []NodeOptimizationSchedulingNode,
	cpuMilli, memBytes map[string]int64,
	daemonCPU, daemonMem, daemonPods int64,
) (map[string]nodeOptimizationNodeCapacity, string) {
	sorted := append([]NodeOptimizationSchedulingNode(nil), nodes...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	capacities := make(map[string]nodeOptimizationNodeCapacity, len(sorted))
	for _, node := range sorted {
		cpu, cpuOK := checkedSubInt64(cpuMilli[node.Name], daemonCPU)
		mem, memOK := checkedSubInt64(memBytes[node.Name], daemonMem)
		pods, podsOK := checkedSubInt64(node.PodCapacity, daemonPods)
		if !cpuOK || !memOK || !podsOK {
			return nil, fmt.Sprintf(
				"pool %s skipped because allocatable capacity of node %s minus DaemonSet overhead cannot be represented as int64",
				pool, node.Name,
			)
		}
		if cpu <= 0 || mem <= 0 {
			return nil, fmt.Sprintf(
				"pool %s skipped because observed DaemonSet per-node overhead leaves no positive CPU or memory capacity for movable workloads on node %s",
				pool, node.Name,
			)
		}
		if pods <= 0 {
			return nil, fmt.Sprintf(
				"pool %s skipped because %d DaemonSet Pods per node leave no allocatable Pod slots of %d for movable workloads on node %s",
				pool, daemonPods, node.PodCapacity, node.Name,
			)
		}
		capacities[node.Name] = nodeOptimizationNodeCapacity{cpuMilli: cpu, memBytes: mem, pods: pods}
	}
	return capacities, ""
}

// NodeOptimizationAllocatableRange is the smallest and largest value of one
// allocatable resource across a pool's nodes.
type NodeOptimizationAllocatableRange struct {
	Min int64
	Max int64
}

// NodeOptimizationNodeAllocatable describes how a pool's nodes differ in
// Status.Allocatable. It is disclosure only: the simulation uses each node's
// own values. PodsKnown is false when a node's Pod count is unknown.
type NodeOptimizationNodeAllocatable struct {
	Known       bool
	CPUMilli    NodeOptimizationAllocatableRange
	MemoryBytes NodeOptimizationAllocatableRange
	PodsKnown   bool
	Pods        NodeOptimizationAllocatableRange
}

// Varies reports whether any known resource differs between nodes.
func (a NodeOptimizationNodeAllocatable) Varies() bool {
	return a.Known && (a.CPUMilli.Min != a.CPUMilli.Max || a.MemoryBytes.Min != a.MemoryBytes.Max ||
		(a.PodsKnown && a.Pods.Min != a.Pods.Max))
}

func nodeOptimizationNodeAllocatableRange(nodes []nodeOptimizationCapacityNode) NodeOptimizationNodeAllocatable {
	if len(nodes) == 0 {
		return NodeOptimizationNodeAllocatable{}
	}
	widen := func(r *NodeOptimizationAllocatableRange, value int64, first bool) {
		if first || value < r.Min {
			r.Min = value
		}
		if first || value > r.Max {
			r.Max = value
		}
	}
	result := NodeOptimizationNodeAllocatable{Known: true, PodsKnown: true}
	for i, node := range nodes {
		widen(&result.CPUMilli, node.cpuMilli, i == 0)
		widen(&result.MemoryBytes, node.memBytes, i == 0)
		if node.podsReason != "" {
			result.PodsKnown = false
			continue
		}
		widen(&result.Pods, node.pods, i == 0)
	}
	if !result.PodsKnown {
		result.Pods = NodeOptimizationAllocatableRange{}
	}
	return result
}
