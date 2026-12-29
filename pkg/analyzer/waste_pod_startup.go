package analyzer

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
)

// A newly created Pending pod alone is not a finding. Require a Kubernetes
// blocker; a volume warning belongs to this exact pod UID and is only useful
// while no process has started. Avoid persisting provider-controlled messages.
func classifyPodStartup(pod corev1.Pod, age int, volumeWarning string) (StalePod, bool) {
	if pod.Status.Phase != corev1.PodPending || pod.DeletionTimestamp != nil {
		return StalePod{}, false
	}
	finding := StalePod{
		Name: pod.Name, Namespace: pod.Namespace, AgeDays: age, Kind: StalePodZombie,
		Severity: "high", Status: "PodStartupBlocked",
		Attribution: newContainerAttribution(pod.UID, nil),
	}
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse && c.Reason == corev1.PodReasonUnschedulable {
			finding.Reason = "Scheduler reports that this pod is unschedulable."
			finding.ObservedEvidence = "PodScheduled=False; reason=Unschedulable."
			return finding, true
		}
	}
	// A Pending pod can have a running or completed init container.
	processObserved := false
	for _, group := range []struct {
		role     string
		statuses []corev1.ContainerStatus
	}{{"init", pod.Status.InitContainerStatuses}, {"application", pod.Status.ContainerStatuses}} {
		var blocked []string
		for _, cs := range group.statuses {
			processObserved = processObserved || cs.State.Running != nil || cs.State.Terminated != nil || cs.RestartCount > 0
			reason := ""
			if w := cs.State.Waiting; w != nil {
				switch w.Reason {
				case "CreateContainerConfigError", "CreateContainerError", "RunContainerError", "InvalidImageName":
					reason = w.Reason
				case "CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff":
					if group.role == "init" {
						reason = w.Reason
					}
				}
			}
			if term := cs.State.Terminated; group.role == "init" && term != nil && term.ExitCode != 0 {
				reason = fmt.Sprintf("exit code %d", term.ExitCode)
			}
			if reason == "" {
				continue
			}
			if blocked = append(blocked, cs.Name); len(blocked) == 1 {
				finding.RestartCount = cs.RestartCount
				finding.Reason = fmt.Sprintf("Pending pod: %s container %s reports %s.", group.role, cs.Name, reason)
				finding.ObservedEvidence = finding.Reason
			}
		}
		if len(blocked) > 0 {
			finding.Attribution = newContainerAttribution(pod.UID, blocked)
			return finding, true
		}
	}
	if !processObserved && volumeWarning != "" {
		finding.Reason = fmt.Sprintf("Volume warning %s observed for this pending pod.", volumeWarning)
		finding.ObservedEvidence = finding.Reason
		return finding, true
	}
	return StalePod{}, false
}
