package analyzer

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// Stable reason codes for pool evidence that the simulator cannot model
// safely. They appear verbatim, in parentheses, in pool warnings, so the
// recommendation contract can classify them without parsing prose.
const (
	nodeOptimizationReasonReadinessUnknown           = "node_readiness_unknown"
	nodeOptimizationReasonPodCapacityUnknown         = "node_pod_capacity_unknown"
	nodeOptimizationReasonPodCapacityInconsistent    = "node_pod_capacity_inconsistent"
	nodeOptimizationReasonStaticPodUnverified        = "static_pod_unverified"
	nodeOptimizationReasonSchedulingEvidenceRequired = "scheduling_node_evidence_required"
)

// nodeOptimizationNodeLoad is fixed demand that stays on one node: static
// Pods, which the kubelet runs from local manifests and no controller can
// reschedule. It consumes CPU, memory and Pod slots on its own node only and
// disappears with that node.
type nodeOptimizationNodeLoad struct {
	cpuMilli int64
	memBytes int64
	pods     int64
}

func (load nodeOptimizationNodeLoad) add(cpuMilli, memBytes int64) (nodeOptimizationNodeLoad, bool) {
	cpu, cpuOK := checkedAddInt64(load.cpuMilli, cpuMilli)
	mem, memOK := checkedAddInt64(load.memBytes, memBytes)
	pods, podsOK := checkedAddInt64(load.pods, 1)
	if !cpuOK || !memOK || !podsOK {
		return load, false
	}
	return nodeOptimizationNodeLoad{cpuMilli: cpu, memBytes: mem, pods: pods}, true
}

// classifyStaticPod identifies a kubelet static Pod by its API mirror. The
// kubelet sets the kubernetes.io/config.mirror annotation on every mirror Pod
// and, since Kubernetes 1.19, a controller reference to its own Node. Either
// signal alone, or a mirror annotation with a different controller, is not
// trustworthy enough to pin a Pod: it returns a reason instead.
func classifyStaticPod(pod corev1.Pod) (bool, string) {
	_, mirrored := pod.Annotations[corev1.MirrorPodAnnotationKey]
	var controller, nodeOwner *string
	for i := range pod.OwnerReferences {
		owner := pod.OwnerReferences[i]
		description := owner.Kind + "/" + owner.Name
		if owner.Controller != nil && *owner.Controller && controller == nil {
			controller = &description
		}
		if owner.Kind == "Node" && nodeOwner == nil {
			nodeOwner = &description
		}
	}
	if !mirrored {
		if nodeOwner != nil {
			return false, fmt.Sprintf(
				"pod is owned by %s but has no %s annotation, so static Pod placement cannot be verified",
				*nodeOwner,
				corev1.MirrorPodAnnotationKey,
			)
		}
		return false, ""
	}
	if controller != nil && *controller != "Node/"+pod.Spec.NodeName {
		return false, fmt.Sprintf(
			"mirror Pod on node %q is controlled by %s, which contradicts static Pod semantics",
			pod.Spec.NodeName,
			*controller,
		)
	}
	return true, ""
}

// withoutDaemonSetNodeAffinity removes the node affinity the DaemonSet
// controller injects into each of its Pods (ScheduleDaemonSetPods, GA in
// Kubernetes 1.17): exactly one required term holding only
// matchFields metadata.name In [<the Pod's node>]. The controller replaces the
// template's required node affinity with that term after using the template
// to choose nodes, so it pins the Pod to the node it already runs on and adds
// no other restriction. Any other matchFields use is returned unchanged and
// still fails closed. The input Pod is never modified.
func withoutDaemonSetNodeAffinity(pod corev1.Pod) corev1.Pod {
	if _, owned := daemonSetControllerUID(pod); !owned || !hasRequiredNodeAffinity(pod) {
		return pod
	}
	terms := pod.Spec.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms
	if len(terms) != 1 || len(terms[0].MatchExpressions) != 0 || len(terms[0].MatchFields) != 1 {
		return pod
	}
	field := terms[0].MatchFields[0]
	if field.Key != "metadata.name" ||
		field.Operator != corev1.NodeSelectorOpIn ||
		len(field.Values) != 1 ||
		strings.TrimSpace(pod.Spec.NodeName) == "" ||
		field.Values[0] != pod.Spec.NodeName {
		return pod
	}
	affinity := *pod.Spec.Affinity
	nodeAffinity := *affinity.NodeAffinity
	nodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution = nil
	affinity.NodeAffinity = &nodeAffinity
	pod.Spec.Affinity = &affinity
	return pod
}

// daemonSetPodEligibleNodeNames is podEligibleNodeNames for a DaemonSet Pod
// assumed to run on every pool node. It honors the scheduler's
// NodeUnschedulable rule: the DaemonSet controller adds a toleration for
// node.kubernetes.io/unschedulable, so its Pods stay on cordoned nodes.
// Readiness is not checked: DaemonSet Pods tolerate the not-ready taints and
// their overhead remains on every node that keeps them.
func daemonSetPodEligibleNodeNames(pod corev1.Pod, nodes []NodeOptimizationSchedulingNode) ([]string, string) {
	pod = withoutDaemonSetNodeAffinity(pod)
	toleratesCordon := podToleratesCordon(pod)
	adjusted := make([]NodeOptimizationSchedulingNode, len(nodes))
	for i, node := range nodes {
		adjusted[i] = node
		if toleratesCordon {
			adjusted[i].Unschedulable = false
		}
	}
	return podEligibleNodeNames(pod, adjusted, false)
}

func podToleratesCordon(pod corev1.Pod) bool {
	_, ok := matchingToleration(pod.Spec.Tolerations, corev1.Taint{
		Key:    corev1.TaintNodeUnschedulable,
		Effect: corev1.TaintEffectNoSchedule,
	})
	return ok
}

// poolNodeEvidenceReason checks the per-node evidence that placement relies
// on: a Ready condition and one valid allocatable Pod count shared by every
// node of the same-shape pool. It returns the pool's Pod capacity, or a
// warning carrying a stable reason code.
func poolNodeEvidenceReason(pool string, nodes []NodeOptimizationSchedulingNode) (int64, string) {
	var podCapacity int64
	for _, node := range nodes {
		if node.Readiness == "" {
			return 0, fmt.Sprintf(
				"pool %s skipped (%s): node %s reports no unambiguous Ready condition",
				pool, nodeOptimizationReasonReadinessUnknown, node.Name,
			)
		}
		if node.PodCapacityReason != "" {
			return 0, fmt.Sprintf(
				"pool %s skipped (%s): node %s %s",
				pool, nodeOptimizationReasonPodCapacityUnknown, node.Name, node.PodCapacityReason,
			)
		}
		if podCapacity != 0 && node.PodCapacity != podCapacity {
			return 0, fmt.Sprintf(
				"pool %s skipped (%s): nodes report allocatable pods %d and %d; same-shape placement requires one value",
				pool, nodeOptimizationReasonPodCapacityInconsistent, podCapacity, node.PodCapacity,
			)
		}
		podCapacity = node.PodCapacity
	}
	return podCapacity, ""
}

// unavailableNodeNames returns the pool nodes that cannot receive relocated
// Pods: not Ready=True, or cordoned.
func unavailableNodeNames(nodes []NodeOptimizationSchedulingNode) map[string]struct{} {
	var unavailable map[string]struct{}
	for _, node := range nodes {
		if node.acceptsNewPods() {
			continue
		}
		if unavailable == nil {
			unavailable = make(map[string]struct{})
		}
		unavailable[node.Name] = struct{}{}
	}
	return unavailable
}

func availableSchedulingNodes(nodes []NodeOptimizationSchedulingNode) []NodeOptimizationSchedulingNode {
	available := make([]NodeOptimizationSchedulingNode, 0, len(nodes))
	for _, node := range nodes {
		if node.acceptsNewPods() {
			available = append(available, node)
		}
	}
	return available
}
