package main

import (
	"sort"

	corev1 "k8s.io/api/core/v1"
)

// nodePod is the compact, immutable per-pod evidence the Nodes page needs to
// list workloads placed on a node. It is projected once per analysis pass from
// the same ClusterSnapshot as every other scan field, so the page never
// retains raw pods or makes another Kubernetes call. Environment values,
// volumes and other pod spec detail are deliberately not copied.
type nodePod struct {
	Namespace, Name, Phase string
	Restarts               int32
	ReadyContainers        int
	TotalContainers        int
	// Reason is the waiting or terminated reason of the first container that
	// is not ready; empty when every container is ready or none reported one.
	Reason string
}

// buildNodePods groups pods by the node they occupy. Membership mirrors
// countPodsByNode exactly (scheduled Running/Pending pods only), so a node's
// pod list length always equals its reported pod count.
func buildNodePods(pods []*corev1.Pod) map[string][]nodePod {
	byNode := make(map[string][]nodePod)
	for _, pod := range pods {
		if pod == nil || pod.Spec.NodeName == "" {
			continue
		}
		if pod.Status.Phase != corev1.PodRunning && pod.Status.Phase != corev1.PodPending {
			continue
		}
		byNode[pod.Spec.NodeName] = append(byNode[pod.Spec.NodeName], projectNodePod(pod))
	}
	for _, list := range byNode {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Namespace != list[j].Namespace {
				return list[i].Namespace < list[j].Namespace
			}
			return list[i].Name < list[j].Name
		})
	}
	return byNode
}

func projectNodePod(pod *corev1.Pod) nodePod {
	p := nodePod{
		Namespace: pod.Namespace, Name: pod.Name, Phase: string(pod.Status.Phase),
		TotalContainers: len(pod.Spec.Containers),
	}
	for _, status := range pod.Status.ContainerStatuses {
		p.Restarts += status.RestartCount
		if status.Ready {
			p.ReadyContainers++
			continue
		}
		if p.Reason != "" {
			continue
		}
		switch {
		case status.State.Waiting != nil:
			p.Reason = status.State.Waiting.Reason
		case status.State.Terminated != nil:
			p.Reason = status.State.Terminated.Reason
		}
	}
	return p
}
