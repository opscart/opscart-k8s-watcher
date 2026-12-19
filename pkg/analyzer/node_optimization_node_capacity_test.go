package analyzer

import (
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// perNodeInput is an N-1 attempt that removes one node of a pool whose nodes
// each have their own capacity.
func perNodeInput(capacities map[string]nodeOptimizationNodeCapacity, removed string, pods ...NodeOptimizationPodInput) NodeOptimizationInput {
	names := make([]string, 0, len(capacities))
	for name := range capacities {
		if name != removed {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return NodeOptimizationInput{
		CurrentNodes: len(capacities), CandidateNodes: len(names), CandidateNodeNames: names,
		removedNodeName: removed, nodeCapacities: capacities, Pods: pods,
	}
}

func gib(n int64) int64 { return n * capacityTestGiB }

func TestPerNodeCapacityEachCandidateKeepsItsOwnRetainedCapacity(t *testing.T) {
	capacities := map[string]nodeOptimizationNodeCapacity{
		"a": {cpuMilli: 8000, memBytes: gib(32), pods: 110},
		"b": {cpuMilli: 8000, memBytes: gib(31), pods: 110},
		"c": {cpuMilli: 8000, memBytes: gib(30), pods: 110},
	}
	for removed, wantMemory := range map[string]int64{"a": gib(61), "b": gib(62), "c": gib(63)} {
		got := runPerNodeAttempt(perNodeInput(capacities, removed))
		if got.Status != NodeOptimizationFit || got.CandidateCPUCapacityMilli != 16000 || got.CandidateMemoryCapacityBytes != wantMemory || got.CandidatePodCapacity != 220 {
			t.Errorf("remove %s: status=%s cpu=%d memory=%d pods=%d, want fit 16000m %d bytes 220 Pods",
				removed, got.Status, got.CandidateCPUCapacityMilli, got.CandidateMemoryCapacityBytes, got.CandidatePodCapacity, wantMemory)
		}
	}
}

// runPerNodeAttempt runs one unbounded attempt.
func runPerNodeAttempt(input NodeOptimizationInput) NodeOptimizationResult {
	return simulateSameShapeNodeCount(input, nil)
}

func TestPerNodeCapacityProofs(t *testing.T) {
	capacities := map[string]nodeOptimizationNodeCapacity{
		"large":   {cpuMilli: 4000, memBytes: gib(16), pods: 110},
		"small-1": {cpuMilli: 4000, memBytes: gib(8), pods: 110},
		"small-2": {cpuMilli: 4000, memBytes: gib(8), pods: 110},
	}
	big := NodeOptimizationPodInput{Namespace: "a", Name: "big", CPURequestMilli: 1000, MemoryRequestBytes: gib(12), sourceNodeName: "large"}

	t.Run("a Pod that fits only the largest node fits while it is retained", func(t *testing.T) {
		got := runPerNodeAttempt(perNodeInput(capacities, "small-1", big))
		if got.Status != NodeOptimizationFit || got.Placements[0].NodeName != "large" {
			t.Fatalf("status=%s placements=%v blockers=%v, want big on large", got.Status, got.Placements, got.Blockers)
		}
	})

	t.Run("removing the largest node proves a Pod that exceeds every retained node", func(t *testing.T) {
		got := runPerNodeAttempt(perNodeInput(capacities, "large", big))
		if got.Status != NodeOptimizationBlockedPodSize || !nodeOptimizationResultIsProof(got) {
			t.Fatalf("status=%s blockers=%v, want a pod-size proof", got.Status, got.Blockers)
		}
		blocker := got.Blockers[0]
		if blocker.Reason != "pod_exceeds_single_node" || len(blocker.Shortfalls) != 1 ||
			blocker.Shortfalls[0] != (NodeOptimizationShortfall{Resource: "memory_bytes", Requested: gib(12), Available: gib(8), Amount: gib(4)}) {
			t.Fatalf("blocker = %+v, want a memory shortfall against the largest retained node", blocker)
		}
	})

	t.Run("no single node offering both resources is a proof without per-resource shortfall", func(t *testing.T) {
		skewed := map[string]nodeOptimizationNodeCapacity{
			"cpu-heavy": {cpuMilli: 8000, memBytes: gib(4), pods: 110},
			"mem-heavy": {cpuMilli: 2000, memBytes: gib(16), pods: 110},
			"gone":      {cpuMilli: 8000, memBytes: gib(16), pods: 110},
		}
		pod := NodeOptimizationPodInput{Name: "p", CPURequestMilli: 4000, MemoryRequestBytes: gib(8), sourceNodeName: "gone"}
		got := runPerNodeAttempt(perNodeInput(skewed, "gone", pod))
		if got.Status != NodeOptimizationBlockedPodSize || len(got.Blockers[0].Shortfalls) != 0 ||
			!strings.Contains(got.Blockers[0].Message, "no retained candidate node provides both") {
			t.Fatalf("status=%s blockers=%+v, want a pod-size proof", got.Status, got.Blockers)
		}
	})

	t.Run("a Pod that exceeds every eligible destination is proven without fixed load", func(t *testing.T) {
		restricted := big
		restricted.sourceNodeName = "small-1"
		restricted.EligibleNodeNames = []string{"small-2"}
		// A second Pod keeps large usable, so the aggregate check passes and
		// only the eligible destination's own capacity rules big out.
		other := NodeOptimizationPodInput{Name: "other", CPURequestMilli: 100, MemoryRequestBytes: gib(1), sourceNodeName: "large"}
		got := runPerNodeAttempt(perNodeInput(capacities, "small-1", restricted, other))
		if got.Status != NodeOptimizationBlockedPodSize || got.Blockers[0].Reason != "pod_exceeds_eligible_node_capacity" {
			t.Fatalf("status=%s blockers=%v, want an eligible-capacity proof", got.Status, got.Blockers)
		}
	})

	t.Run("sufficient aggregate capacity with a failed placement stays unproven", func(t *testing.T) {
		uneven := map[string]nodeOptimizationNodeCapacity{
			"x":    {cpuMilli: 3000, memBytes: gib(8), pods: 110},
			"y":    {cpuMilli: 1000, memBytes: gib(8), pods: 110},
			"gone": {cpuMilli: 4000, memBytes: gib(8), pods: 110},
		}
		pods := []NodeOptimizationPodInput{
			{Name: "p1", CPURequestMilli: 2000, MemoryRequestBytes: gib(1), sourceNodeName: "gone"},
			{Name: "p2", CPURequestMilli: 2000, MemoryRequestBytes: gib(1), sourceNodeName: "gone"},
		}
		got := runPerNodeAttempt(perNodeInput(uneven, "gone", pods...))
		if got.CandidateCPUCapacityMilli != 4000 || got.TotalCPURequestMilli != 4000 {
			t.Fatalf("capacity=%d requests=%d, want aggregate exactly sufficient", got.CandidateCPUCapacityMilli, got.TotalCPURequestMilli)
		}
		if got.Status != NodeOptimizationPlacementNotFound || nodeOptimizationResultIsProof(got) {
			t.Fatalf("status=%s blockers=%v, want an unproven placement failure", got.Status, got.Blockers)
		}
	})

	t.Run("aggregate shortfall is exact against each retained node", func(t *testing.T) {
		pods := []NodeOptimizationPodInput{
			{Name: "p1", CPURequestMilli: 100, MemoryRequestBytes: gib(8), sourceNodeName: "large"},
			{Name: "p2", CPURequestMilli: 100, MemoryRequestBytes: gib(8), sourceNodeName: "large"},
			{Name: "p3", CPURequestMilli: 100, MemoryRequestBytes: gib(1), sourceNodeName: "small-1"},
		}
		got := runPerNodeAttempt(perNodeInput(capacities, "large", pods...))
		if got.Status != NodeOptimizationBlockedAggregate || got.Blockers[0].Shortfalls[0] != (NodeOptimizationShortfall{Resource: "memory_bytes", Requested: gib(17), Available: gib(16), Amount: gib(1)}) {
			t.Fatalf("status=%s blockers=%+v, want a 1 GiB memory proof", got.Status, got.Blockers)
		}
		if got := runPerNodeAttempt(perNodeInput(capacities, "small-1", pods...)); got.Status != NodeOptimizationFit {
			t.Fatalf("removing the small node: status=%s blockers=%v, want fit in 24 GiB", got.Status, got.Blockers)
		}
	})

	t.Run("each node's fixed load is charged against that node only", func(t *testing.T) {
		input := perNodeInput(capacities, "small-1", NodeOptimizationPodInput{Name: "p", CPURequestMilli: 3500, MemoryRequestBytes: gib(1), sourceNodeName: "small-1"})
		input.fixedLoads = map[string]nodeOptimizationNodeLoad{"large": {cpuMilli: 1000, memBytes: gib(1), pods: 1}}
		got := runPerNodeAttempt(input)
		if got.Status != NodeOptimizationFit || got.Placements[0].NodeName != "small-2" || got.CandidateCPUCapacityMilli != 7000 || got.CandidateMemoryCapacityBytes != gib(23) {
			t.Fatalf("status=%s placements=%v cpu=%d memory=%d, want p on small-2 with 7000m and 23 GiB usable", got.Status, got.Placements, got.CandidateCPUCapacityMilli, got.CandidateMemoryCapacityBytes)
		}
	})
}

func TestPerNodeCapacityRejectsInvalidEvidence(t *testing.T) {
	pod := NodeOptimizationPodInput{Name: "p", CPURequestMilli: 1, MemoryRequestBytes: 1}
	valid := nodeOptimizationNodeCapacity{cpuMilli: 1000, memBytes: gib(1), pods: 10}
	for _, tt := range []struct {
		name   string
		third  *nodeOptimizationNodeCapacity
		reason string
	}{
		{"missing node", nil, "node_capacity"},
		{"zero CPU", &nodeOptimizationNodeCapacity{memBytes: gib(1), pods: 10}, "node_cpu_capacity"},
		{"negative memory", &nodeOptimizationNodeCapacity{cpuMilli: 1000, memBytes: -1, pods: 10}, "node_memory_capacity"},
		{"zero Pods", &nodeOptimizationNodeCapacity{cpuMilli: 1000, memBytes: gib(1)}, "node_pod_capacity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			capacities := map[string]nodeOptimizationNodeCapacity{"a": valid, "gone": valid}
			input := perNodeInput(capacities, "gone", pod)
			input.CandidateNodeNames = []string{"a", "b"}
			input.CandidateNodes = 2
			if tt.third != nil {
				capacities["b"] = *tt.third
			}
			if got := runPerNodeAttempt(input); got.Status != NodeOptimizationInvalidInput || got.Blockers[0].Reason != tt.reason {
				t.Fatalf("result = %s %v, want invalid %s", got.Status, got.Blockers, tt.reason)
			}
		})
	}
	t.Run("overflowing sums are invalid", func(t *testing.T) {
		huge := nodeOptimizationNodeCapacity{cpuMilli: math.MaxInt64, memBytes: gib(1), pods: 10}
		got := runPerNodeAttempt(perNodeInput(map[string]nodeOptimizationNodeCapacity{"a": huge, "b": huge, "gone": valid}, "gone", pod))
		if got.Status != NodeOptimizationInvalidInput || got.Blockers[0].Reason != "candidate_cpu_capacity_overflow" {
			t.Fatalf("result = %s %v, want invalid candidate_cpu_capacity_overflow", got.Status, got.Blockers)
		}
	})
}

// Per-node capacity with equal values must decide exactly as the uniform
// fields do, so pools whose nodes agree keep their CAP-02 results.
func TestPerNodeCapacityMatchesUniformCapacity(t *testing.T) {
	pods := []NodeOptimizationPodInput{
		{Namespace: "a", Name: "w0", CPURequestMilli: 1500, MemoryRequestBytes: gib(2), sourceNodeName: "n-0"},
		{Namespace: "a", Name: "w1", CPURequestMilli: 700, MemoryRequestBytes: gib(3), sourceNodeName: "n-1"},
		{Namespace: "a", Name: "w2", CPURequestMilli: 2200, MemoryRequestBytes: gib(1), sourceNodeName: "n-2"},
		{Namespace: "a", Name: "w3", CPURequestMilli: 300, MemoryRequestBytes: gib(4), sourceNodeName: "n-0", EligibleNodeNames: []string{"n-2"}},
	}
	same := nodeOptimizationNodeCapacity{cpuMilli: 4000, memBytes: gib(8), pods: 3}
	perNode := perNodeInput(map[string]nodeOptimizationNodeCapacity{"n-0": same, "n-1": same, "n-2": same}, "n-0", pods...)
	uniform := perNode
	uniform.nodeCapacities = nil
	uniform.NodeCPUCapacityMilli, uniform.NodeMemoryCapacityBytes, uniform.NodePodCapacity = same.cpuMilli, same.memBytes, same.pods
	if a, b := runPerNodeAttempt(perNode), runPerNodeAttempt(uniform); !reflect.DeepEqual(a, b) {
		t.Fatalf("per-node result differs from uniform:\n%+v\n%+v", a, b)
	}
}

func TestPerNodeCapacityPipeline(t *testing.T) {
	created := 0
	podsOn := func(cpuMilli, memBytes int64, nodes ...string) []corev1.Pod {
		pods := make([]corev1.Pod, 0, len(nodes))
		for _, node := range nodes {
			created++
			pods = append(pods, capacityTestPod("a", fmt.Sprintf("w-%03d", created), node, cpuMilli, memBytes))
		}
		return pods
	}

	t.Run("small memory variation within one pool is simulated", func(t *testing.T) {
		specs := capacityTestNodes(3)
		for i := range specs {
			specs[i].memBytes = gib(8) - int64(i)*8<<10
		}
		scenario, got := runCapacityTestPipeline(t, specs, podsOn(500, gib(1), "n-0", "n-1", "n-2"))
		if scenario == nil || got.Status != NodeOptimizationRecommendationSimulationPassed || !got.NodeAllocatable.Varies() {
			t.Fatalf("status = %s blockers %v, want a simulated pool with varying allocatable", got.Status, got.Blockers)
		}
		if want := 2*gib(8) - (8<<10 + 16<<10); scenario.Simulation.CandidateMemoryCapacityBytes != want {
			t.Fatalf("retained memory = %d, want %d", scenario.Simulation.CandidateMemoryCapacityBytes, want)
		}
	})

	t.Run("material memory variation: removing the small node fits, removing a large one is proven infeasible", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[0].memBytes, specs[1].memBytes, specs[2].memBytes = gib(16), gib(16), gib(4)
		// 22 GiB of requests: the two large nodes hold it, a large and a
		// small node (20 GiB) do not.
		pods := append(podsOn(100, gib(7), "n-0", "n-1"), podsOn(100, gib(4), "n-0", "n-1")...)
		pods = append(pods, capacityTestPod("a", "edge", "n-2", 100, 0))
		scenario, got := runCapacityTestPipeline(t, specs, pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-2" {
			t.Fatalf("status = %s removed = %s blockers %v, want n-2 removed", got.Status, scenario.RemovedNodeName, got.Blockers)
		}
		for _, outcome := range got.CandidateOutcomes[:2] {
			if outcome.Classification != NodeOptimizationClassificationBlocked || outcome.ReasonCode != "insufficient_memory" {
				t.Fatalf("candidate %s = %s %s, want blocked by memory", outcome.Node, outcome.Classification, outcome.ReasonCode)
			}
		}
	})

	t.Run("different CPU allocatable", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[0].cpuMilli, specs[1].cpuMilli, specs[2].cpuMilli = 4000, 4000, 2000
		// 7500m of requests: the two 4-core nodes hold it, a 4-core and the
		// 2-core node (6000m) do not.
		pods := append(append(podsOn(3500, gib(1), "n-0"), podsOn(3000, gib(1), "n-1")...), podsOn(1000, gib(1), "n-2")...)
		scenario, got := runCapacityTestPipeline(t, specs, pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-2" || scenario.Simulation.CandidateCPUCapacityMilli != 8000 {
			t.Fatalf("status = %s blockers %v, want n-2 removed with 8000m retained", got.Status, got.Blockers)
		}
		for _, outcome := range got.CandidateOutcomes[:2] {
			if outcome.Classification != NodeOptimizationClassificationBlocked || outcome.ReasonCode != "insufficient_cpu" {
				t.Fatalf("candidate %s = %s %s, want blocked by CPU (6000m < 7500m)", outcome.Node, outcome.Classification, outcome.ReasonCode)
			}
		}
	})

	t.Run("different allocatable Pod limits", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[0].pods, specs[1].pods, specs[2].pods = "6", "6", "4"
		var pods []corev1.Pod
		for i, node := range []string{"n-0", "n-0", "n-0", "n-0", "n-1", "n-1", "n-1", "n-1", "n-2", "n-2", "n-2"} {
			pods = append(pods, capacityTestPod("a", "tiny-"+string(rune('a'+i)), node, 10, 1<<20))
		}
		scenario, got := runCapacityTestPipeline(t, specs, pods)
		if scenario == nil || scenario.RemovedNodeName != "n-2" || got.RetainedPodCapacity != 12 {
			t.Fatalf("removed = %v retained slots = %d blockers %v, want n-2 removed with 12 slots", scenario != nil, got.RetainedPodCapacity, got.Blockers)
		}
		for _, outcome := range got.CandidateOutcomes[:2] {
			if outcome.Classification != NodeOptimizationClassificationBlocked || outcome.ReasonCode != "insufficient_pod_slots" {
				t.Fatalf("candidate %s = %s %s, want blocked by Pod slots (10 < 11)", outcome.Node, outcome.Classification, outcome.ReasonCode)
			}
		}
		if got.NodeAllocatable.Pods != (NodeOptimizationAllocatableRange{Min: 4, Max: 6}) {
			t.Fatalf("Pod range = %+v, want 4-6", got.NodeAllocatable.Pods)
		}
	})

	t.Run("cordoned and NotReady large nodes give no usable capacity", func(t *testing.T) {
		for _, mutate := range []func(*capacityTestNode){
			func(n *capacityTestNode) { n.unschedulable = true },
			func(n *capacityTestNode) { n.readiness = corev1.ConditionFalse },
		} {
			specs := capacityTestNodes(3)
			specs[0].memBytes = gib(16)
			mutate(&specs[0])
			// The 12 GiB Pod fits only n-0, which accepts no new Pods.
			pods := []corev1.Pod{capacityTestPod("a", "big", "n-0", 100, gib(12)), capacityTestPod("a", "w", "n-1", 100, gib(1))}
			_, got := runCapacityTestPipeline(t, specs, pods)
			if got.Classification == NodeOptimizationClassificationFeasible {
				t.Fatalf("classification = %s, want no feasible removal", got.Classification)
			}
			if outcome := got.CandidateOutcomes[0]; outcome.Classification != NodeOptimizationClassificationBlocked || outcome.ReasonCode != "pod_exceeds_node_capacity" {
				t.Fatalf("removing n-0 = %s %s, want proven: big exceeds every retained node", outcome.Classification, outcome.ReasonCode)
			}
			for _, outcome := range got.CandidateOutcomes[1:] {
				if outcome.Classification == NodeOptimizationClassificationBlocked {
					t.Fatalf("removing %s = blocked %s; big may stay on n-0, so no proof holds", outcome.Node, outcome.ReasonCode)
				}
			}
		}
	})

	t.Run("node input order does not change the result", func(t *testing.T) {
		specs := capacityTestNodes(4)
		for i := range specs {
			specs[i].memBytes = gib(8) - int64(i)*gib(1)
			specs[i].cpuMilli = 4000 - int64(i%2)*500
		}
		pods := podsOn(900, gib(2), "n-0", "n-0", "n-1", "n-1", "n-2", "n-3", "n-3")
		first, firstRec := runCapacityTestPipeline(t, specs, pods)
		reversedSpecs := append([]capacityTestNode(nil), specs...)
		reversedPods := append([]corev1.Pod(nil), pods...)
		for i, j := 0, len(reversedSpecs)-1; i < j; i, j = i+1, j-1 {
			reversedSpecs[i], reversedSpecs[j] = reversedSpecs[j], reversedSpecs[i]
		}
		for i, j := 0, len(reversedPods)-1; i < j; i, j = i+1, j-1 {
			reversedPods[i], reversedPods[j] = reversedPods[j], reversedPods[i]
		}
		second, secondRec := runCapacityTestPipeline(t, reversedSpecs, reversedPods)
		if !reflect.DeepEqual(first.Simulation, second.Simulation) || !reflect.DeepEqual(firstRec.CandidateOutcomes, secondRec.CandidateOutcomes) ||
			first.NodeAllocatable != second.NodeAllocatable {
			t.Fatalf("results depend on input order:\n%+v\n%+v", first.Simulation, second.Simulation)
		}
	})

	t.Run("uniform pools report no variation", func(t *testing.T) {
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), podsOn(500, gib(1), "n-0"))
		if got.NodeAllocatable.Varies() || got.NodeAllocatable.MemoryBytes.Min != gib(8) {
			t.Fatalf("allocatable = %+v, want uniform 8 GiB", got.NodeAllocatable)
		}
	})
}

func TestPerNodeCapacityFailsSafeOnMissingOrInvalidAllocatable(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*corev1.Node)
		want   string
	}{
		{"missing memory", func(n *corev1.Node) { delete(n.Status.Allocatable, corev1.ResourceMemory) }, "capacity is unavailable"},
		{"missing CPU", func(n *corev1.Node) { delete(n.Status.Allocatable, corev1.ResourceCPU) }, "capacity is unavailable"},
		{"overflowing memory", func(n *corev1.Node) { n.Status.Allocatable[corev1.ResourceMemory] = resource.MustParse("8Ei") }, "outside the int64 representable range"},
		{"missing Pods", func(n *corev1.Node) { delete(n.Status.Allocatable, corev1.ResourcePods) }, "allocatable pods is not reported"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			specs := capacityTestNodes(3)
			nodes := make([]corev1.Node, 0, len(specs))
			for _, spec := range specs {
				nodes = append(nodes, spec.node())
			}
			tt.mutate(&nodes[1])
			summary, recommendation := runNodeCapacityPipeline(nodes, []corev1.Pod{capacityTestPod("a", "w", "n-0", 100, gib(1))})
			if len(summary.Scenarios) != 0 || recommendation.Classification == NodeOptimizationClassificationFeasible ||
				!strings.Contains(strings.Join(summary.Warnings, " "), tt.want) {
				t.Fatalf("scenarios = %d classification = %s warnings %v, want pool skipped with %q", len(summary.Scenarios), recommendation.Classification, summary.Warnings, tt.want)
			}
		})
	}
}

func runNodeCapacityPipeline(nodes []corev1.Node, pods []corev1.Pod) (NodeOptimizationSnapshotSummary, NodeOptimizationRecommendation) {
	infos := make([]models.NodeInfo, 0, len(nodes))
	for _, node := range nodes {
		infos = append(infos, NodeInfoFromNode(node))
	}
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		infos, pods, BuildNodeOptimizationSchedulingEvidence(infos, nodes), BuildNodeOptimizationStorageEvidence(nil, nil))
	for _, recommendation := range BuildNodeOptimizationRecommendations(summary, pods) {
		if recommendation.PoolKey.PoolName == "p" {
			return summary, recommendation
		}
	}
	return summary, NodeOptimizationRecommendation{}
}

// Resource arithmetic stays available, per node, when an unrelated
// scheduling constraint keeps the pool from being simulated.
func TestPerNodeCapacityObservationWithUnsupportedSemantics(t *testing.T) {
	specs := capacityTestNodes(3)
	specs[0].memBytes, specs[1].memBytes, specs[2].memBytes = gib(8), gib(7), gib(6)
	unsupported := capacityTestPod("a", "pinned", "n-0", 100, gib(1))
	unsupported.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpDoesNotExist}},
		}}},
	}}
	_, got := runCapacityTestPipeline(t, specs, []corev1.Pod{unsupported, capacityTestPod("a", "w", "n-1", 100, gib(2))})
	observation := got.CapacityObservation
	if got.Classification != NodeOptimizationClassificationInsufficientEvidence || observation == nil || !observation.Memory.Known {
		t.Fatalf("classification = %s observation = %+v, want insufficient evidence with memory arithmetic", got.Classification, observation)
	}
	// No fixed load: each node's usable memory is its allocatable.
	want := map[string]int64{"n-0": gib(13), "n-1": gib(14), "n-2": gib(15)}
	for _, candidate := range observation.Candidates {
		if candidate.RetainedMemoryBytes != want[candidate.RemovedNode] || candidate.RemainingMemoryBytes != want[candidate.RemovedNode]-gib(3) {
			t.Fatalf("candidate %+v, want retained %d", candidate, want[candidate.RemovedNode])
		}
	}
	if !observation.NodeAllocatable.Varies() || observation.NodeAllocatable.MemoryBytes != (NodeOptimizationAllocatableRange{Min: gib(6), Max: gib(8)}) {
		t.Fatalf("allocatable = %+v, want memory 6-8 GiB", observation.NodeAllocatable)
	}
}
