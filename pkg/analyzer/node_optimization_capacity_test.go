package analyzer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const capacityTestGiB = int64(1) << 30

// capacityTestNode describes one synthetic Kubernetes Node of pool "p".
// Zero values give a realistic Ready node of 4000m / 8 GiB / 110 Pods.
type capacityTestNode struct {
	name          string
	zone          string
	cpuMilli      int64
	memBytes      int64
	pods          string // allocatable pods; "" = 110, "-" = omitted
	readiness     corev1.ConditionStatus
	noReady       bool
	unschedulable bool
	labels        map[string]string
	taints        []corev1.Taint
}

func (spec capacityTestNode) node() corev1.Node {
	zone := spec.zone
	if zone == "" {
		zone = "zone-1"
	}
	labels := map[string]string{
		"agentpool":                             "p",
		"node.kubernetes.io/instance-type":      "shape-4c8g",
		"kubernetes.azure.com/scalesetpriority": "regular",
		corev1.LabelTopologyRegion:              "region-1",
		corev1.LabelTopologyZone:                zone,
		corev1.LabelHostname:                    spec.name,
		corev1.LabelOSStable:                    "linux",
		corev1.LabelArchStable:                  "amd64",
	}
	for key, value := range spec.labels {
		labels[key] = value
	}
	cpuMilli, memBytes := spec.cpuMilli, spec.memBytes
	if cpuMilli == 0 {
		cpuMilli = 4000
	}
	if memBytes == 0 {
		memBytes = 8 * capacityTestGiB
	}
	allocatable := corev1.ResourceList{
		corev1.ResourceCPU:    *resource.NewMilliQuantity(cpuMilli, resource.DecimalSI),
		corev1.ResourceMemory: *resource.NewQuantity(memBytes, resource.BinarySI),
	}
	switch spec.pods {
	case "":
		allocatable[corev1.ResourcePods] = resource.MustParse("110")
	case "-":
	default:
		allocatable[corev1.ResourcePods] = resource.MustParse(spec.pods)
	}
	var conditions []corev1.NodeCondition
	if !spec.noReady {
		readiness := spec.readiness
		if readiness == "" {
			readiness = corev1.ConditionTrue
		}
		conditions = append(conditions, corev1.NodeCondition{Type: corev1.NodeReady, Status: readiness})
	}
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: spec.name, Labels: labels, UID: types.UID("uid-" + spec.name)},
		Spec: corev1.NodeSpec{
			ProviderID:    "azure:///synthetic/" + spec.name,
			Taints:        spec.taints,
			Unschedulable: spec.unschedulable,
		},
		Status: corev1.NodeStatus{
			Allocatable: allocatable,
			Conditions:  conditions,
			NodeInfo:    corev1.NodeSystemInfo{Architecture: "amd64", OperatingSystem: "linux"},
		},
	}
}

func capacityTestNodes(count int) []capacityTestNode {
	specs := make([]capacityTestNode, count)
	for i := range specs {
		specs[i] = capacityTestNode{name: fmt.Sprintf("n-%d", i), zone: fmt.Sprintf("zone-%d", i%3+1)}
	}
	return specs
}

// capacityTestPod is a ReplicaSet-owned Running Pod with exact requests.
func capacityTestPod(namespace, name, nodeName string, cpuMilli, memBytes int64) corev1.Pod {
	controller := true
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			UID:       types.UID("uid-" + namespace + "-" + name),
			Labels:    map[string]string{"app": name},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: name + "-rs",
				UID: types.UID("rs-" + name), Controller: &controller,
			}},
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
			Containers: []corev1.Container{{Name: "main", Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
				corev1.ResourceCPU:    *resource.NewMilliQuantity(cpuMilli, resource.DecimalSI),
				corev1.ResourceMemory: *resource.NewQuantity(memBytes, resource.BinarySI),
			}}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

// runCapacityTestPipeline mirrors the dashboard's buildNodeOptimization and
// returns pool "p"'s scenario (nil when skipped) and recommendation.
func runCapacityTestPipeline(t *testing.T, specs []capacityTestNode, pods []corev1.Pod) (*NodeOptimizationScenario, NodeOptimizationRecommendation) {
	t.Helper()
	nodes := make([]corev1.Node, 0, len(specs))
	infos := make([]models.NodeInfo, 0, len(specs))
	for _, spec := range specs {
		node := spec.node()
		nodes = append(nodes, node)
		infos = append(infos, NodeInfoFromNode(node))
	}
	scheduling := BuildNodeOptimizationSchedulingEvidence(infos, nodes)
	storage := BuildNodeOptimizationStorageEvidence(nil, nil)
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(infos, pods, scheduling, storage)
	var scenario *NodeOptimizationScenario
	for i := range summary.Scenarios {
		if summary.Scenarios[i].PoolKey.PoolName == "p" {
			scenario = &summary.Scenarios[i]
		}
	}
	for _, recommendation := range BuildNodeOptimizationRecommendations(summary, pods) {
		if recommendation.PoolKey.PoolName == "p" {
			return scenario, recommendation
		}
	}
	t.Fatalf("no recommendation for pool p; warnings=%v", summary.Warnings)
	return nil, NodeOptimizationRecommendation{}
}

func recommendationHasCode(recommendation NodeOptimizationRecommendation, code string) bool {
	for _, blocker := range recommendation.Blockers {
		if blocker.Code == code {
			return true
		}
	}
	return false
}

func TestNodeOptimizationAllocatablePodCount(t *testing.T) {
	podsOn := func(nodes ...string) []corev1.Pod {
		pods := make([]corev1.Pod, 0, len(nodes))
		for i, node := range nodes {
			pods = append(pods, capacityTestPod("a", fmt.Sprintf("tiny-%d", i), node, 10, 1<<20))
		}
		return pods
	}
	withPods := func(specs []capacityTestNode, pods string) []capacityTestNode {
		for i := range specs {
			specs[i].pods = pods
		}
		return specs
	}

	// REL-1A C15: three nodes of allocatable pods=3 and seven tiny Pods. Any
	// two retained nodes hold six Pods, so every removal is infeasible.
	t.Run("C15 seven Pods onto two nodes of three slots is blocked", func(t *testing.T) {
		_, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "3"),
			podsOn("n-0", "n-0", "n-0", "n-1", "n-1", "n-2", "n-2"))
		if got.Status != NodeOptimizationRecommendationBlocked || !recommendationHasCode(got, "insufficient_pod_slots") {
			t.Fatalf("status = %s blockers %#v, want BLOCKED insufficient_pod_slots", got.Status, got.Blockers)
		}
		if got.RetainedPodCapacity != 6 {
			t.Fatalf("RetainedPodCapacity = %d, want 6", got.RetainedPodCapacity)
		}
	})

	t.Run("exact fit of six Pods passes", func(t *testing.T) {
		_, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "3"),
			podsOn("n-0", "n-0", "n-1", "n-1", "n-2", "n-2"))
		if got.Status != NodeOptimizationRecommendationSimulationPassed || got.PodsAssigned != 6 || got.RetainedPodCapacity != 6 {
			t.Fatalf("status = %s assigned=%d slots=%d blockers %#v, want SIMULATION_PASSED 6/6", got.Status, got.PodsAssigned, got.RetainedPodCapacity, got.Blockers)
		}
		perNode := map[string]int{}
		for _, assignment := range got.Assignments {
			perNode[assignment.DestinationNode]++
		}
		for node, count := range perNode {
			if count > 3 {
				t.Fatalf("node %s received %d Pods, above allocatable pods=3", node, count)
			}
		}
	})

	t.Run("DaemonSet Pods hold one slot per node", func(t *testing.T) {
		// pods=4 with one DaemonSet leaves 3 slots per node: 6 movable Pods
		// fit two nodes exactly and a 7th does not.
		daemon := func(node string) corev1.Pod {
			pod := capacityTestPod("kube-system", "agent-"+node, node, 10, 1<<20)
			controller := true
			pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "agent", UID: "ds-agent", Controller: &controller}}
			return pod
		}
		base := podsOn("n-0", "n-0", "n-1", "n-1", "n-2", "n-2")
		fit := append(append([]corev1.Pod(nil), base...), daemon("n-0"), daemon("n-1"), daemon("n-2"))
		if _, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "4"), fit); got.Status != NodeOptimizationRecommendationSimulationPassed {
			t.Fatalf("exact fit status = %s blockers %#v, want SIMULATION_PASSED", got.Status, got.Blockers)
		}
		over := append(fit, capacityTestPod("a", "tiny-extra", "n-0", 10, 1<<20))
		if _, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "4"), over); got.Status != NodeOptimizationRecommendationBlocked ||
			!recommendationHasCode(got, "insufficient_pod_slots") {
			t.Fatalf("one-over status = %s blockers %#v, want BLOCKED insufficient_pod_slots", got.Status, got.Blockers)
		}
	})

	t.Run("static Pods hold a slot on their own node only", func(t *testing.T) {
		// A static Pod on every node leaves 2+2 slots after any removal: four
		// movable Pods fit and a fifth does not; the static Pods never move.
		statics := []corev1.Pod{staticTestPod("static-n-0", "n-0", 10), staticTestPod("static-n-1", "n-1", 10), staticTestPod("static-n-2", "n-2", 10)}
		fit := append(podsOn("n-0", "n-0", "n-1", "n-2"), statics...)
		_, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "3"), fit)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || got.PodsConsidered != 4 || got.RetainedPodCapacity != 4 {
			t.Fatalf("exact fit = %s considered=%d slots=%d blockers %#v, want SIMULATION_PASSED 4/4", got.Status, got.PodsConsidered, got.RetainedPodCapacity, got.Blockers)
		}
		for _, assignment := range got.Assignments {
			if strings.HasPrefix(assignment.PodName, "static-") {
				t.Fatalf("static Pod %s was assigned a destination", assignment.PodName)
			}
		}
		over := append(fit, capacityTestPod("a", "tiny-extra", "n-1", 10, 1<<20))
		if _, got := runCapacityTestPipeline(t, withPods(capacityTestNodes(3), "3"), over); got.Status != NodeOptimizationRecommendationBlocked ||
			!recommendationHasCode(got, "insufficient_pod_slots") {
			t.Fatalf("one-over status = %s blockers %#v, want BLOCKED insufficient_pod_slots", got.Status, got.Blockers)
		}
	})

	for _, tt := range []struct {
		name   string
		mutate func([]capacityTestNode)
		code   string
	}{
		{"missing count", func(s []capacityTestNode) { s[1].pods = "-" }, nodeOptimizationReasonPodCapacityUnknown},
		{"zero count", func(s []capacityTestNode) { s[1].pods = "0" }, nodeOptimizationReasonPodCapacityUnknown},
		{"fractional count", func(s []capacityTestNode) { s[1].pods = "1500m" }, nodeOptimizationReasonPodCapacityUnknown},
		{"inconsistent counts", func(s []capacityTestNode) { s[1].pods = "30" }, nodeOptimizationReasonPodCapacityInconsistent},
	} {
		t.Run("fails closed on "+tt.name, func(t *testing.T) {
			specs := capacityTestNodes(3)
			tt.mutate(specs)
			scenario, got := runCapacityTestPipeline(t, specs, podsOn("n-0"))
			if scenario != nil || got.Status != NodeOptimizationRecommendationPartial || !recommendationHasCode(got, tt.code) {
				t.Fatalf("scenario=%v status=%s blockers %#v, want skipped PARTIAL %s", scenario != nil, got.Status, got.Blockers, tt.code)
			}
		})
	}

	t.Run("simulator rejects a non-positive Pod capacity", func(t *testing.T) {
		got := SimulateSameShapeNodeCount(NodeOptimizationInput{
			CurrentNodes: 2, CandidateNodes: 1, NodeCPUCapacityMilli: 1000, NodeMemoryCapacityBytes: 1000,
			Pods: []NodeOptimizationPodInput{{Name: "a", CPURequestMilli: 1, MemoryRequestBytes: 1}},
		})
		if got.Status != NodeOptimizationInvalidInput || got.Blockers[0].Reason != "node_pod_capacity" {
			t.Fatalf("result = %#v, want invalid node_pod_capacity", got)
		}
	})
}

func TestNodeOptimizationNodeReadiness(t *testing.T) {
	// REL-1A C14: n-1 is Ready=False without the lifecycle taint. Removing n-0
	// would need n-1; removing n-1 itself is feasible and must be found.
	pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 3000, capacityTestGiB), capacityTestPod("a", "w1", "n-2", 3000, capacityTestGiB)}
	for _, tt := range []struct {
		name      string
		readiness corev1.ConditionStatus
		taints    []corev1.Taint
	}{
		{name: "C14 Ready=False without taint", readiness: corev1.ConditionFalse},
		{name: "Ready=Unknown", readiness: corev1.ConditionUnknown},
		{name: "C14b Ready=False with not-ready taint", readiness: corev1.ConditionFalse,
			taints: []corev1.Taint{{Key: corev1.TaintNodeNotReady, Effect: corev1.TaintEffectNoSchedule}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			specs := capacityTestNodes(3)
			specs[1].readiness = tt.readiness
			specs[1].taints = tt.taints
			scenario, got := runCapacityTestPipeline(t, specs, pods)
			if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-1" {
				t.Fatalf("status = %s removed=%s blockers %#v, want SIMULATION_PASSED removing unavailable n-1", got.Status, scenario.RemovedNodeName, got.Blockers)
			}
		})
	}

	t.Run("no Pod is placed on a retained unavailable node", func(t *testing.T) {
		// Removing n-0 leaves n-1 (NotReady) and n-2: w0 cannot use n-1, and
		// n-2 has room for only one of the two 3000m Pods.
		specs := capacityTestNodes(3)
		specs[1].readiness = corev1.ConditionFalse
		scenario, _ := runCapacityTestPipeline(t, specs, pods)
		attempt := simulateSameShapeNodeCount(NodeOptimizationInput{
			CurrentNodes: 3, CandidateNodes: 2, CandidateNodeNames: []string{"n-1", "n-2"},
			NodeCPUCapacityMilli: 4000, NodeMemoryCapacityBytes: 8 * capacityTestGiB, NodePodCapacity: 110,
			removedNodeName: "n-0", unavailableNodes: map[string]struct{}{"n-1": {}},
			Pods: []NodeOptimizationPodInput{
				{Namespace: "a", Name: "w0", CPURequestMilli: 3000, MemoryRequestBytes: capacityTestGiB, EligibleNodeNames: []string{"n-2"}, sourceNodeName: "n-0"},
				{Namespace: "a", Name: "w1", CPURequestMilli: 3000, MemoryRequestBytes: capacityTestGiB, EligibleNodeNames: []string{"n-2"}, sourceNodeName: "n-2"},
			},
		}, nil)
		if attempt.Status != NodeOptimizationBlockedAggregate || attempt.UsableCandidateNodes != 1 || attempt.CandidateCPUCapacityMilli != 4000 {
			t.Fatalf("removing n-0 = %#v, want aggregate proof over one usable node", attempt)
		}
		for _, placement := range scenario.Simulation.Placements {
			if placement.NodeName == "n-1" {
				t.Fatalf("pod %s placed on NotReady n-1", placement.PodName)
			}
		}
	})

	for _, tt := range []struct {
		name       string
		conditions []corev1.NodeCondition
	}{
		{name: "missing Ready condition"},
		{name: "contradictory Ready conditions", conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue}, {Type: corev1.NodeReady, Status: corev1.ConditionFalse},
		}},
	} {
		t.Run("fails closed on "+tt.name, func(t *testing.T) {
			specs := capacityTestNodes(3)
			specs[2].noReady = true
			nodes := make([]corev1.Node, 0, len(specs))
			infos := make([]models.NodeInfo, 0, len(specs))
			for _, spec := range specs {
				node := spec.node()
				if spec.noReady {
					node.Status.Conditions = tt.conditions
				}
				nodes = append(nodes, node)
				infos = append(infos, NodeInfoFromNode(node))
			}
			evidence := BuildNodeOptimizationSchedulingEvidence(infos, nodes)
			if evidence.Nodes["n-2"].Readiness != "" {
				t.Fatalf("readiness = %q, want unknown", evidence.Nodes["n-2"].Readiness)
			}
			summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingEvidence(infos, pods, evidence)
			got := BuildNodeOptimizationRecommendations(summary, pods)
			if len(summary.Scenarios) != 0 || len(got) != 1 || got[0].Status != NodeOptimizationRecommendationPartial ||
				!recommendationHasCode(got[0], nodeOptimizationReasonReadinessUnknown) {
				t.Fatalf("recommendations = %#v, want PARTIAL %s", got, nodeOptimizationReasonReadinessUnknown)
			}
		})
	}
}

func TestNodeOptimizationUsableCapacity(t *testing.T) {
	// REL-1A C13: n-2 is cordoned. Removing n-0 leaves only n-1 usable, so
	// retained capacity is 4000m and CPU headroom 25 %, not 62.5 %.
	t.Run("C13 cordoned retained node is excluded from headroom", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[2].unschedulable = true
		pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 1500, capacityTestGiB), capacityTestPod("a", "w1", "n-1", 1500, capacityTestGiB)}
		scenario, got := runCapacityTestPipeline(t, specs, pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-0" {
			t.Fatalf("status = %s removed=%s blockers %#v, want SIMULATION_PASSED removing n-0", got.Status, scenario.RemovedNodeName, got.Blockers)
		}
		if got.UsableCandidateNodeCount != 1 || got.RetainedCPUCapacityMilli != 4000 || got.CPUHeadroomMilli != 1000 ||
			got.CPUHeadroomPercent == nil || *got.CPUHeadroomPercent != 25 {
			t.Fatalf("usable=%d retained=%d headroom=%d percent=%v, want 1/4000/1000/25", got.UsableCandidateNodeCount, got.RetainedCPUCapacityMilli, got.CPUHeadroomMilli, got.CPUHeadroomPercent)
		}
		if got.RetainedPodCapacity != 110 || got.RetainedMemoryCapacityBytes != 8*capacityTestGiB {
			t.Fatalf("retained pods/memory = %d/%d, want 110/%d", got.RetainedPodCapacity, got.RetainedMemoryCapacityBytes, 8*capacityTestGiB)
		}
	})

	t.Run("static Pod load reduces usable capacity", func(t *testing.T) {
		pods := []corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB), staticTestPod("static-n-1", "n-1", 1500)}
		_, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || got.RetainedCPUCapacityMilli != 6500 || got.RetainedPodCapacity != 219 {
			t.Fatalf("status=%s retained CPU=%d pods=%d, want SIMULATION_PASSED 6500m/219", got.Status, got.RetainedCPUCapacityMilli, got.RetainedPodCapacity)
		}
	})

	t.Run("no usable capacity and nothing to place reports no percentage", func(t *testing.T) {
		specs := capacityTestNodes(2)
		specs[0].unschedulable = true
		specs[1].unschedulable = true
		_, got := runCapacityTestPipeline(t, specs, nil)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || got.RetainedCPUCapacityMilli != 0 ||
			got.CPUHeadroomPercent != nil || got.MemoryHeadroomPercent != nil {
			t.Fatalf("recommendation = %#v, want SIMULATION_PASSED with zero capacity and no percentages", got)
		}
	})

	t.Run("demand on an unusable retained node does not prove a shortfall", func(t *testing.T) {
		// w2 sits on cordoned n-2. A full repack needs 7000m on usable n-1, but
		// draining n-0 would leave w2 in place, so the shortfall is unproven.
		got := simulateSameShapeNodeCount(NodeOptimizationInput{
			CurrentNodes: 3, CandidateNodes: 2, CandidateNodeNames: []string{"n-1", "n-2"},
			NodeCPUCapacityMilli: 4000, NodeMemoryCapacityBytes: 8 * capacityTestGiB, NodePodCapacity: 110,
			removedNodeName: "n-0", unavailableNodes: map[string]struct{}{"n-2": {}},
			Pods: []NodeOptimizationPodInput{
				{Namespace: "a", Name: "w0", CPURequestMilli: 2000, MemoryRequestBytes: 1, EligibleNodeNames: []string{"n-1"}, sourceNodeName: "n-0"},
				{Namespace: "a", Name: "w2", CPURequestMilli: 3000, MemoryRequestBytes: 1, EligibleNodeNames: []string{"n-1"}, sourceNodeName: "n-2"},
			},
		}, nil)
		if got.Status != NodeOptimizationPlacementNotFound || nodeOptimizationResultIsProof(got) ||
			len(got.Blockers) != 1 || got.Blockers[0].Reason != "aggregate_cpu_capacity" {
			t.Fatalf("result = %#v, want unproven aggregate_cpu_capacity", got)
		}
	})

	t.Run("capacity arithmetic overflow fails closed", func(t *testing.T) {
		got := SimulateSameShapeNodeCount(NodeOptimizationInput{
			CurrentNodes: 3, CandidateNodes: 2, NodeCPUCapacityMilli: 1000, NodeMemoryCapacityBytes: 1000,
			NodePodCapacity: 1 << 62,
		})
		if got.Status != NodeOptimizationInvalidInput || got.Blockers[0].Reason != "candidate_pod_capacity_overflow" {
			t.Fatalf("result = %#v, want candidate_pod_capacity_overflow", got)
		}
	})
}
