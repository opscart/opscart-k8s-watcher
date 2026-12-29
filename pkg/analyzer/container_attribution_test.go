package analyzer

import (
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Each finding is attributed to every container that meets its own condition,
// whatever the container order.
func TestContainerAttribution(t *testing.T) {
	now := time.Now()
	ended := func(reason string, exit int32) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{Reason: reason, ExitCode: exit,
			StartedAt: metav1.NewTime(now.Add(-2 * time.Minute)), FinishedAt: metav1.NewTime(now.Add(-time.Minute))}
	}
	running := func(name string, ready bool, restarts int32, last *corev1.ContainerStateTerminated) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, Ready: ready, RestartCount: restarts, LastTerminationState: corev1.ContainerState{Terminated: last},
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-time.Minute))}}}
	}
	waiting := func(name, reason string, last *corev1.ContainerStateTerminated) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, RestartCount: 5, LastTerminationState: corev1.ContainerState{Terminated: last},
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}}
	}
	terminated := func(name string) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, RestartCount: 5, State: corev1.ContainerState{Terminated: ended("Error", 1)}}
	}
	event := func(container, uid string) corev1.Event {
		ev := probeWarningEvent("shop", "api-1", "Readiness probe failed: timeout")
		ev.InvolvedObject.UID = "pod-uid"
		if uid != "" {
			ev.InvolvedObject.UID = "other"
		}
		if container != "" {
			ev.InvolvedObject.FieldPath = "spec.containers{" + container + "}"
		}
		return ev
	}
	ok := running("proxy", true, 0, nil)
	for name, tc := range map[string]struct {
		phase        corev1.PodPhase
		init, status []corev1.ContainerStatus
		events       []corev1.Event
		finding      string
		want         string
	}{
		"waiting":                   {status: []corev1.ContainerStatus{ok, waiting("app", "CrashLoopBackOff", nil)}, finding: "CrashLoopBackOff", want: "app"},
		"terminated":                {status: []corev1.ContainerStatus{ok, terminated("app")}, finding: "Error", want: "app"},
		"between failures":          {status: []corev1.ContainerStatus{ok, running("app", true, 5, ended("Error", 1))}, finding: "CrashLoopBackOff", want: "app"},
		"two loops, two states":     {status: []corev1.ContainerStatus{waiting("app", "CrashLoopBackOff", nil), terminated("worker")}, finding: "CrashLoopBackOff", want: "app worker"},
		"OOM beside another loop":   {status: []corev1.ContainerStatus{waiting("app", "CrashLoopBackOff", nil), running("worker", true, 1, ended("OOMKilled", 137))}, finding: "OOMKilled", want: "worker"},
		"loop beside an image pull": {status: []corev1.ContainerStatus{waiting("app", "CrashLoopBackOff", nil), waiting("worker", "ErrImagePull", nil)}, finding: "CrashLoopBackOff", want: "app"},
		"two image pulls":           {status: []corev1.ContainerStatus{waiting("app", "ImagePullBackOff", nil), waiting("worker", "ErrImagePull", nil)}, finding: "ImagePullBackOff", want: "app worker"},
		"highest restart count":     {status: []corev1.ContainerStatus{running("app", true, 40, nil), running("worker", true, 12, nil)}, finding: "HighRestartCount", want: "app"},
		"equal restart counts":      {status: []corev1.ContainerStatus{running("app", true, 40, nil), running("worker", true, 40, nil)}, finding: "HighRestartCount", want: "app worker"},
		"probe event names one":     {status: []corev1.ContainerStatus{running("app", false, 0, nil), running("worker", false, 0, nil)}, events: []corev1.Event{event("worker", "")}, finding: "ProbeFailure", want: "worker"},
		"probe event names none":    {status: []corev1.ContainerStatus{running("app", false, 0, nil), running("proxy", false, 0, nil)}, events: []corev1.Event{event("", "")}, finding: "ProbeFailure", want: "app"},
		"probe event of a recovered container": {status: []corev1.ContainerStatus{running("app", false, 0, nil), running("worker", true, 0, nil)}, events: []corev1.Event{event("worker", "")},
			finding: "ProbeFailure", want: ""},
		"probe event of an earlier pod": {status: []corev1.ContainerStatus{running("app", false, 0, nil), ok}, events: []corev1.Event{event("proxy", "other")}, finding: "ProbeFailure", want: "app"},
		"blocked application containers": {phase: corev1.PodPending, status: []corev1.ContainerStatus{waiting("app", "CreateContainerConfigError", nil), waiting("worker", "CreateContainerConfigError", nil)},
			finding: "PodStartupBlocked", want: "app worker"},
		"blocked init container": {phase: corev1.PodPending, init: []corev1.ContainerStatus{waiting("migrate", "CrashLoopBackOff", nil)}, status: []corev1.ContainerStatus{waiting("app", "PodInitializing", nil)},
			finding: "PodStartupBlocked", want: "migrate"},
	} {
		t.Run(name, func(t *testing.T) {
			pod := notReadyPod("shop", "api-1", 24*time.Hour, now)
			pod.UID = "pod-uid"
			if tc.phase != "" {
				pod.Status.Phase = tc.phase
			}
			probe := &corev1.Probe{}
			pod.Spec.Containers = []corev1.Container{{Name: "app", ReadinessProbe: probe}, {Name: "worker", ReadinessProbe: probe}, {Name: "proxy"}}
			pod.Status.InitContainerStatuses = tc.init
			for range 2 {
				pod.Status.ContainerStatuses = tc.status
				got := analyzeStalePods([]corev1.Pod{pod}, tc.events, 7, now)
				if len(got) != 1 || got[0].Status != tc.finding || got[0].Attribution == nil || got[0].Attribution.PodUID != "pod-uid" {
					t.Fatalf("finding %+v", got)
				}
				if names := strings.Join(got[0].Attribution.Containers, " "); names != tc.want {
					t.Errorf("attributed to %q, want %q", names, tc.want)
				}
				slices.Reverse(tc.status)
			}
		})
	}
}
