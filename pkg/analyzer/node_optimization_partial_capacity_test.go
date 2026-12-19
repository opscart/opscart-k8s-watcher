package analyzer

import (
	"math"
	"strings"
	"testing"
)

func TestCapacityObservationForUnsupportedPool(t *testing.T) {
	_, recommendations := syntheticAKSStorageCluster().run()
	system := storageFixtureRecommendation(recommendations, "system")
	observation := system.CapacityObservation
	if observation == nil {
		t.Fatalf("system recommendation has no capacity observation")
	}

	// Two 4-CPU / 16-GiB / 110-Pod nodes; six 50m / 64-MiB DaemonSet Pods per
	// node; six 100m / 128-MiB add-ons and one 500m / 2-GiB Pod.
	const nodeCPU, nodeMem, nodePods = 4000, int64(16) << 30, 110
	const dsCPU, dsMem, dsPods = 300, int64(6*64) << 20, 6
	wantCPU := int64(2 * (nodeCPU - dsCPU))
	wantMem := 2 * (nodeMem - dsMem)
	wantPods := int64(2 * (nodePods - dsPods))
	requestedCPU, requestedMem := int64(6*100+500), int64(6*128<<20)+2<<30
	if observation.NodeCount != 2 || observation.AvailableNodeCount != 2 || observation.WorkloadPodCount != 7 {
		t.Fatalf("observation = %#v, want 2 available nodes and 7 workload Pods", observation)
	}
	for name, got := range map[string]NodeOptimizationCapacityMetric{"cpu": observation.CPU, "memory": observation.Memory, "pods": observation.PodSlots} {
		if !got.Known {
			t.Fatalf("%s metric omitted: %s", name, got.OmittedReason)
		}
	}
	if observation.CPU.Usable != wantCPU || observation.CPU.Requested != requestedCPU ||
		observation.Memory.Usable != wantMem || observation.Memory.Requested != requestedMem ||
		observation.PodSlots.Usable != wantPods || observation.PodSlots.Requested != 7 {
		t.Fatalf("observation = %#v, want usable %d/%d/%d", observation, wantCPU, wantMem, wantPods)
	}
	if !observation.FixedOverhead.Known || observation.FixedOverhead.DaemonSetPodCount != 12 || observation.FixedOverhead.DaemonSetCPUMilli != 2*dsCPU {
		t.Fatalf("fixed overhead = %#v, want 12 DaemonSet Pods", observation.FixedOverhead)
	}
	if len(observation.Candidates) != 2 {
		t.Fatalf("candidates = %#v, want one per node", observation.Candidates)
	}
	for _, candidate := range observation.Candidates {
		if candidate.RetainedCPUMilli != wantCPU/2 || candidate.RemainingCPUMilli != wantCPU/2-requestedCPU ||
			candidate.RetainedPodSlots != wantPods/2 || candidate.RemainingPodSlots != wantPods/2-7 {
			t.Fatalf("candidate = %#v, want one retained node's capacity", candidate)
		}
	}
}

func TestCapacityObservationIsNeverAPlacement(t *testing.T) {
	_, recommendations := syntheticAKSStorageCluster().run()
	system := storageFixtureRecommendation(recommendations, "system")
	if system.Classification != NodeOptimizationClassificationInsufficientEvidence || system.Status != NodeOptimizationRecommendationPartial {
		t.Fatalf("system = %q/%q, want insufficient evidence despite ample capacity", system.Classification, system.Status)
	}
	if len(system.Assignments) != 0 || system.PodsAssigned != 0 || system.ProofKind != "" || len(system.VerifiedChecks) != 0 {
		t.Fatalf("system = %#v, a resource-only observation must carry no placement or passed check", system)
	}
	if system.RetainedCPUCapacityMilli != 0 || system.CPUHeadroomPercent != nil || system.PodSlotHeadroom != nil {
		t.Fatalf("system = %#v, observation must not populate simulation headroom fields", system)
	}
}

func TestCapacityObservationHandlesHeterogeneousAndUnavailableNodes(t *testing.T) {
	c := azureFilesTestPool()
	c.infos[1].CPUCapacity, c.infos[1].MemGBCapacity = 16, 64
	c.nodes[2].Spec.Unschedulable = true
	c.addStorage(storageFixtureAzureDisk("orders", "disk", "pv-disk", "region-1-1"))
	c.pods = append(c.pods,
		storageFixturePod("orders", "db-0", "user-a", 1000, 1<<30, "disk"),
		storageFixturePod("orders", "web-0", "user-b", 500, 1<<30),
		staticTestPod("static-proxy", "user-a", 250),
	)
	_, recommendations := c.run()
	observation := storageFixtureRecommendation(recommendations, "user").CapacityObservation
	if observation == nil {
		t.Fatalf("no capacity observation for a heterogeneous pool")
	}
	// user-a: 8000 - 250 static; user-b: 16000; user-c cordoned.
	if observation.AvailableNodeCount != 2 || observation.CPU.Usable != 7750+16000 || observation.CPU.Requested != 1500 {
		t.Fatalf("cpu = %#v available = %d, want exact per-node sum excluding the cordoned node", observation.CPU, observation.AvailableNodeCount)
	}
	byNode := make(map[string]NodeOptimizationCapacityCandidate)
	for _, candidate := range observation.Candidates {
		byNode[candidate.RemovedNode] = candidate
	}
	if byNode["user-a"].RetainedCPUMilli != 16000 || byNode["user-b"].RetainedCPUMilli != 7750 || byNode["user-c"].RetainedCPUMilli != 23750 {
		t.Fatalf("candidates = %#v, want candidate-specific retained capacity", observation.Candidates)
	}
	if observation.FixedOverhead.StaticPodCount != 1 || observation.FixedOverhead.StaticCPUMilli != 250 {
		t.Fatalf("fixed overhead = %#v, want the static Pod", observation.FixedOverhead)
	}
}

func TestCapacityObservationOmitsUnestablishedMetrics(t *testing.T) {
	nodes := []nodeOptimizationCapacityNode{
		{name: "a", available: true, cpuMilli: math.MaxInt64, memBytes: 1 << 30, pods: 10},
		{name: "b", available: true, cpuMilli: math.MaxInt64, memBytes: 1 << 30, podsReason: "missing"},
	}
	observation := buildNodeOptimizationCapacityObservation(nodes, nodeOptimizationNodeLoad{cpuMilli: 1, memBytes: 1, pods: 1}, true)
	if observation.CPU.Known || !strings.Contains(observation.CPU.OmittedReason, "int64") || observation.CPU.Usable != 0 {
		t.Fatalf("cpu = %#v, want omitted for overflow", observation.CPU)
	}
	if observation.PodSlots.Known || observation.PodSlots.OmittedReason != capacityOmittedPodSlotUnknown {
		t.Fatalf("pods = %#v, want omitted for unknown allocatable count", observation.PodSlots)
	}
	if !observation.Memory.Known || observation.Memory.Usable != 2<<30 {
		t.Fatalf("memory = %#v, want independently established", observation.Memory)
	}
	for _, candidate := range observation.Candidates {
		if candidate.RetainedCPUMilli != 0 || candidate.RemainingPodSlots != 0 || candidate.RetainedMemoryBytes != 1<<30 {
			t.Fatalf("candidate = %#v, omitted metrics must stay zero", candidate)
		}
	}

	invalid := buildNodeOptimizationCapacityObservation(nodes[:1], nodeOptimizationNodeLoad{}, false)
	if invalid.CPU.Known || invalid.Memory.Known || invalid.PodSlots.Known {
		t.Fatalf("observation = %#v, want every metric omitted when observed requests overflowed", invalid)
	}
}
