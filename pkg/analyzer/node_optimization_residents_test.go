package analyzer

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// staticTestPod is a kubelet static Pod's API mirror as the API server
// exposes it: the config.mirror annotation and a controller reference to its
// own Node.
func staticTestPod(name, nodeName string, cpuMilli int64) corev1.Pod {
	pod := capacityTestPod("kube-system", name, nodeName, cpuMilli, capacityTestGiB)
	controller := true
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "v1", Kind: "Node", Name: nodeName, UID: types.UID("uid-" + nodeName), Controller: &controller,
	}}
	pod.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "hash", "kubernetes.io/config.source": "file"}
	return pod
}

// controllerDaemonSetPod is a DaemonSet Pod as the DaemonSet controller
// creates it: a controller reference, the injected required node affinity
// matchFields metadata.name In [<node>], and the controller's default
// tolerations for not-ready, unreachable and unschedulable nodes.
func controllerDaemonSetPod(name, nodeName string, cpuMilli int64) corev1.Pod {
	pod := capacityTestPod("kube-system", name+"-"+nodeName, nodeName, cpuMilli, 64<<20)
	controller := true
	pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: name, UID: types.UID("ds-" + name), Controller: &controller}}
	pod.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
			MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{nodeName}}},
		}}},
	}}
	pod.Spec.Tolerations = []corev1.Toleration{
		{Key: corev1.TaintNodeNotReady, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute},
		{Key: corev1.TaintNodeUnreachable, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute},
		{Key: corev1.TaintNodeUnschedulable, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule},
	}
	return pod
}

func TestNodeOptimizationStaticPods(t *testing.T) {
	// REL-1A W06: static Pods of 2000m pinned to n-1 and n-2 leave 2000m free
	// on each, so the 3000m app on n-0 cannot move and removing n-0 is proven
	// infeasible. Removing n-1 instead drops its static Pod with the node and
	// leaves the app in place, which is feasible; the static Pods never move.
	t.Run("W06 static Pods are fixed load, not movable workloads", func(t *testing.T) {
		attempt := simulateSameShapeNodeCount(NodeOptimizationInput{
			CurrentNodes: 3, CandidateNodes: 2, CandidateNodeNames: []string{"n-1", "n-2"},
			NodeCPUCapacityMilli: 4000, NodeMemoryCapacityBytes: 8 * capacityTestGiB, NodePodCapacity: 110,
			removedNodeName: "n-0",
			fixedLoads: map[string]nodeOptimizationNodeLoad{
				"n-1": {cpuMilli: 2000, memBytes: capacityTestGiB, pods: 1},
				"n-2": {cpuMilli: 2000, memBytes: capacityTestGiB, pods: 1},
			},
			Pods: []NodeOptimizationPodInput{{Namespace: "a", Name: "app", CPURequestMilli: 3000, MemoryRequestBytes: capacityTestGiB, sourceNodeName: "n-0"}},
		}, nil)
		if attempt.Status != NodeOptimizationBlockedPodSize || attempt.Blockers[0].Reason != "pod_exceeds_eligible_node_capacity" {
			t.Fatalf("removing n-0 = %#v, want pod_exceeds_eligible_node_capacity proof", attempt)
		}

		pods := []corev1.Pod{
			capacityTestPod("a", "app", "n-0", 3000, capacityTestGiB),
			staticTestPod("static-n-1", "n-1", 2000),
			staticTestPod("static-n-2", "n-2", 2000),
		}
		scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-1" {
			t.Fatalf("status = %s removed=%s blockers %#v, want SIMULATION_PASSED removing n-1", got.Status, scenario.RemovedNodeName, got.Blockers)
		}
		if scenario.EligiblePodCount != 1 || got.PodsConsidered != 1 || got.RetainedCPUCapacityMilli != 6000 {
			t.Fatalf("eligible=%d considered=%d retained=%d, want only the app movable over 6000m usable", scenario.EligiblePodCount, got.PodsConsidered, got.RetainedCPUCapacityMilli)
		}
		for _, assignment := range got.Assignments {
			if strings.HasPrefix(assignment.PodName, "static-") {
				t.Fatalf("static Pod %s was assigned %s", assignment.PodName, assignment.DestinationNode)
			}
		}
	})

	t.Run("static Pod on the removed node disappears with it", func(t *testing.T) {
		pods := []corev1.Pod{capacityTestPod("a", "app", "n-1", 3000, capacityTestGiB), staticTestPod("static-n-0", "n-0", 3900)}
		scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.RemovedNodeName != "n-0" || got.RetainedCPUCapacityMilli != 8000 {
			t.Fatalf("status=%s removed=%s retained=%d, want SIMULATION_PASSED removing n-0 with 8000m usable", got.Status, scenario.RemovedNodeName, got.RetainedCPUCapacityMilli)
		}
	})

	for _, tt := range []struct {
		name   string
		mutate func(*corev1.Pod)
	}{
		{"Node owner without mirror annotation", func(pod *corev1.Pod) { pod.Annotations = nil }},
		{"mirror annotation with a ReplicaSet controller", func(pod *corev1.Pod) {
			controller := true
			pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", UID: "rs", Controller: &controller}}
		}},
		{"mirror annotation controlled by another Node", func(pod *corev1.Pod) { pod.OwnerReferences[0].Name = "n-2" }},
	} {
		t.Run("fails closed on "+tt.name, func(t *testing.T) {
			pod := staticTestPod("static-n-1", "n-1", 100)
			tt.mutate(&pod)
			scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), []corev1.Pod{pod})
			if scenario != nil || got.Status != NodeOptimizationRecommendationPartial || !recommendationHasCode(got, nodeOptimizationReasonStaticPodUnverified) {
				t.Fatalf("scenario=%v status=%s blockers %#v, want PARTIAL %s", scenario != nil, got.Status, got.Blockers, nodeOptimizationReasonStaticPodUnverified)
			}
		})
	}

	t.Run("pre-1.19 mirror Pod without owner is static", func(t *testing.T) {
		pod := staticTestPod("static-n-1", "n-1", 100)
		pod.OwnerReferences = nil
		if static, reason := classifyStaticPod(pod); !static || reason != "" {
			t.Fatalf("classifyStaticPod = %v %q, want static", static, reason)
		}
	})
}

func TestNodeOptimizationDaemonSetControllerAffinity(t *testing.T) {
	daemonSetOn := func(nodes ...string) []corev1.Pod {
		pods := make([]corev1.Pod, 0, len(nodes))
		for _, node := range nodes {
			pods = append(pods, controllerDaemonSetPod("kube-proxy", node, 500))
		}
		return pods
	}

	// REL-1A W07: real DaemonSet Pods carry controller-injected matchFields.
	// 500m per node of overhead leaves 3500m, so two 3500m Pods fit exactly.
	t.Run("W07 controller-generated DaemonSet Pods are per-node overhead", func(t *testing.T) {
		pods := append([]corev1.Pod{
			capacityTestPod("a", "w0", "n-0", 3500, capacityTestGiB),
			capacityTestPod("a", "w1", "n-1", 3500, capacityTestGiB),
		}, daemonSetOn("n-0", "n-1", "n-2")...)
		scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		if got.Status != NodeOptimizationRecommendationSimulationPassed || scenario.DaemonSetCount != 1 || scenario.DaemonSetCPUPerNodeMilli != 500 {
			t.Fatalf("status=%s blockers=%#v scenario=%v, want SIMULATION_PASSED with 500m DaemonSet overhead", got.Status, got.Blockers, scenario)
		}
		if got.RetainedPodCapacity != 2*109 {
			t.Fatalf("RetainedPodCapacity = %d, want 218 after one DaemonSet slot per node", got.RetainedPodCapacity)
		}
	})

	t.Run("one millicore over overhead-adjusted capacity is blocked", func(t *testing.T) {
		pods := append([]corev1.Pod{
			capacityTestPod("a", "w0", "n-0", 3501, capacityTestGiB),
			capacityTestPod("a", "w1", "n-1", 3500, capacityTestGiB),
		}, daemonSetOn("n-0", "n-1", "n-2")...)
		if _, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods); got.Status != NodeOptimizationRecommendationBlocked || !recommendationHasCode(got, "pod_exceeds_node_capacity") {
			t.Fatalf("status = %s blockers %#v, want BLOCKED pod_exceeds_node_capacity", got.Status, got.Blockers)
		}
	})

	t.Run("cordoned node keeps DaemonSet overhead it tolerates", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[2].unschedulable = true
		pods := append([]corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}, daemonSetOn("n-0", "n-1", "n-2")...)
		if _, got := runCapacityTestPipeline(t, specs, pods); got.Status != NodeOptimizationRecommendationSimulationPassed || got.UsableCandidateNodeCount != 1 {
			t.Fatalf("status = %s usable=%d blockers %#v, want SIMULATION_PASSED on one usable node", got.Status, got.UsableCandidateNodeCount, got.Blockers)
		}
	})

	t.Run("user taint not tolerated by the DaemonSet still fails closed", func(t *testing.T) {
		specs := capacityTestNodes(3)
		specs[1].taints = []corev1.Taint{{Key: "dedicated", Value: "db", Effect: corev1.TaintEffectNoSchedule}}
		pods := append([]corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}, daemonSetOn("n-0", "n-1", "n-2")...)
		if scenario, got := runCapacityTestPipeline(t, specs, pods); scenario != nil || got.Status != NodeOptimizationRecommendationPartial {
			t.Fatalf("scenario=%v status=%s, want skipped PARTIAL", scenario != nil, got.Status)
		}
	})

	t.Run("DaemonSet not observed on every node fails closed", func(t *testing.T) {
		pods := append([]corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}, daemonSetOn("n-0", "n-1")...)
		scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
		if scenario != nil || got.Status != NodeOptimizationRecommendationPartial ||
			!strings.Contains(got.Blockers[0].Message, "observed on 2 of 3 distinct nodes") {
			t.Fatalf("scenario=%v status=%s blockers %#v, want partial-scope PARTIAL", scenario != nil, got.Status, got.Blockers)
		}
	})

	for _, tt := range []struct {
		name   string
		mutate func(*corev1.Pod)
	}{
		{"matchFields naming another node", func(pod *corev1.Pod) {
			pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchFields[0].Values = []string{"n-2"}
		}},
		{"matchFields with NotIn", func(pod *corev1.Pod) {
			pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchFields[0].Operator = corev1.NodeSelectorOpNotIn
		}},
		{"matchFields alongside a user term", func(pod *corev1.Pod) {
			terms := &pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
			*terms = append(*terms, corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: "disk", Operator: corev1.NodeSelectorOpExists}}})
		}},
		{"matchFields on a non-DaemonSet Pod", func(pod *corev1.Pod) { pod.OwnerReferences[0].Kind = "ReplicaSet" }},
	} {
		t.Run("rejects "+tt.name, func(t *testing.T) {
			pods := append([]corev1.Pod{capacityTestPod("a", "w0", "n-0", 1000, capacityTestGiB)}, daemonSetOn("n-0", "n-1", "n-2")...)
			tt.mutate(&pods[2])
			scenario, got := runCapacityTestPipeline(t, capacityTestNodes(3), pods)
			if scenario != nil || got.Status != NodeOptimizationRecommendationPartial {
				t.Fatalf("scenario=%v status=%s blockers %#v, want skipped PARTIAL", scenario != nil, got.Status, got.Blockers)
			}
		})
	}

	t.Run("recognizing the injected term does not modify the Pod", func(t *testing.T) {
		pod := controllerDaemonSetPod("kube-proxy", "n-0", 100)
		stripped := withoutDaemonSetNodeAffinity(pod)
		if hasRequiredNodeAffinity(stripped) || !hasRequiredNodeAffinity(pod) {
			t.Fatalf("stripped=%v original=%v, want only the copy without required node affinity", hasRequiredNodeAffinity(stripped), hasRequiredNodeAffinity(pod))
		}
	})
}
