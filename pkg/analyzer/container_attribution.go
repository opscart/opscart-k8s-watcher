package analyzer

import (
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

// ContainerAttribution names the containers whose own status or events meet
// the condition a pod finding reports, recorded while the finding is
// classified. It is not part of the finding's identity. No container means the
// condition belongs to none in particular; several means Kubernetes reports it
// for each of them, and no order among them is implied (they are sorted by name).
type ContainerAttribution struct {
	PodUID     types.UID
	Containers []string
}

func newContainerAttribution(uid types.UID, names []string) *ContainerAttribution {
	names = slices.Clone(names)
	slices.Sort(names)
	return &ContainerAttribution{PodUID: uid, Containers: slices.Compact(names)}
}

// attributedContainers selects the containers that meet the condition the
// finding's status names. A container that shows a different failure is not
// one of them, even when the classifier merged both into one finding.
func attributedContainers(status string, issues []models.EmergencyIssue) []string {
	var names []string
	most := 0
	for _, issue := range issues {
		switch status {
		case "CrashLoopBackOff", "Error":
			// The same loop, seen while the kubelet waits, right after a run
			// ended or between two failures.
			if issue.Reason != "CrashLoopBackOff" && issue.Reason != "Error" {
				continue
			}
		case "ImagePullBackOff", "ErrImagePull":
			if issue.Reason != "ImagePullBackOff" && issue.Reason != "ErrImagePull" {
				continue
			}
		case "HighRestartCount":
			// The finding is about the count, so the highest count meets it.
			if issue.Reason != status || issue.Restarts < most {
				continue
			}
			if issue.Restarts > most {
				most, names = issue.Restarts, nil
			}
		default:
			if issue.Reason != status {
				continue
			}
		}
		if issue.Container != "" {
			names = append(names, issue.Container)
		}
	}
	return names
}

// probeFailingContainers names the containers of a probe-failure finding: those
// a probe event of this pod names and that are still failing or restarting.
// Without such an event, they are the unready containers that define a probe.
// An event about a container that has recovered never implicates another one.
func probeFailingContainers(pod corev1.Pod, named map[string]bool, now time.Time) []string {
	var names []string
	for _, cs := range pod.Status.ContainerStatuses {
		if len(named) == 0 && !cs.Ready && containerHasProbe(pod.Spec.Containers, cs.Name) ||
			named[cs.Name] && (!cs.Ready || inRestartLoop(cs, now)) {
			names = append(names, cs.Name)
		}
	}
	for _, cs := range pod.Status.InitContainerStatuses { // native sidecars have probes
		if named[cs.Name] && !cs.Ready {
			names = append(names, cs.Name)
		}
	}
	return names
}

// eventContainer is the container an event's field path names, if any.
func eventContainer(ev corev1.Event) string {
	for _, prefix := range []string{"spec.containers{", "spec.initContainers{"} {
		if name, ok := strings.CutPrefix(ev.InvolvedObject.FieldPath, prefix); ok {
			if name, ok = strings.CutSuffix(name, "}"); ok {
				return name
			}
		}
	}
	return ""
}
