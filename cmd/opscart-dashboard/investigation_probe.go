package main

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
)

// An explicit container belongs to the finding. Otherwise a pod-scoped probe
// event does not identify an individual container if multiple targets are unready.
func probeInvestigationContainer(pod *corev1.Pod, selected string) string {
	target := ""
	for _, status := range pod.Status.ContainerStatuses {
		if status.Name == selected {
			return selected
		}
		if selected != "" || status.Ready {
			continue
		}
		if target != "" {
			return ""
		}
		target = status.Name
	}
	return target
}

func probeInvestigationHints(pod *corev1.Pod, target string) []investigationHint {
	inspect := investigationHint{
		Confidence: "high",
		Title:      "Check the probe failure event",
		Reason:     "The kubelet event identifies the probe and its observed failure. Compare it with the handler configured on the affected container.",
		Command:    fmt.Sprintf("kubectl describe pod %s -n %s", shellQuote(pod.Name), shellQuote(pod.Namespace)),
	}
	for _, status := range pod.Status.ContainerStatuses {
		if status.Name != target {
			continue
		}
		logs := fmt.Sprintf("kubectl logs %s -n %s -c %s", shellQuote(pod.Name), shellQuote(pod.Namespace), shellQuote(target))
		if !status.Ready && status.State.Running != nil {
			return []investigationHint{{
				Confidence: "high",
				Title:      "Inspect current container logs",
				Reason:     "The affected container is running and unready. Check its logs for application errors at the time of the probe failure.",
				Command:    logs,
			}, inspect}
		}
		if status.RestartCount > 0 {
			return []investigationHint{inspect, {
				Confidence: "medium",
				Title:      "Inspect the previous container run",
				Reason:     "Compare its last log entries with the probe and termination events to establish why the container restarted.",
				Command:    logs + " --previous",
			}}
		}
	}
	return []investigationHint{inspect}
}
