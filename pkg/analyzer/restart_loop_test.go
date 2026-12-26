package analyzer

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// loopingPod runs now, after a last run that lasted ran and ended ago.
func loopingPod(now time.Time, ready bool, restarts int32, ran, ago time.Duration, exit int32) corev1.Pod {
	ended := now.Add(-ago)
	pod := notReadyPod("payments", "api-1", 24*time.Hour, now)
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "app", Ready: ready, RestartCount: restarts,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(ended.Add(time.Second))}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: exit,
			StartedAt: metav1.NewTime(ended.Add(-ran)), FinishedAt: metav1.NewTime(ended)}}}}
	return pod
}

// A container between two failures of a loop keeps the finding it has while
// the kubelet waits, and loses it once it has run as long as the kubelet asks.
func TestRestartLoopWhileRunning(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		pod  corev1.Pod
		want string
	}{
		"ready after a short run":   {loopingPod(now, true, 5, 5*time.Second, time.Minute, 1), "CrashLoopBackOff"},
		"unready after a short run": {loopingPod(now, false, 5, 5*time.Second, time.Minute, 1), "CrashLoopBackOff"},
		"clean exit":                {loopingPod(now, true, 5, 5*time.Second, time.Minute, 0), "CrashLoopBackOff"},
		"many restarts keep type":   {loopingPod(now, true, 35, 5*time.Second, time.Minute, 1), "CrashLoopBackOff"},
		"one restart":               {loopingPod(now, true, 1, 5*time.Second, time.Minute, 1), ""},
		"stable for ten minutes":    {loopingPod(now, true, 5, 5*time.Second, 10*time.Minute, 1), ""},
		"last run was long":         {loopingPod(now, true, 5, time.Hour, time.Minute, 1), ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzeStalePods([]corev1.Pod{tc.pod}, nil, 7, now)
			status := ""
			if len(got) == 1 && got[0].Kind == StalePodZombie {
				status = got[0].Status
			}
			if status != tc.want {
				t.Errorf("status %q, want %q: %+v", status, tc.want, got)
			}
		})
	}
	unknown := loopingPod(now, true, 5, 5*time.Second, time.Minute, 1)
	unknown.Status.ContainerStatuses[0].LastTerminationState.Terminated.FinishedAt = metav1.Time{}
	if got := analyzeStalePods([]corev1.Pod{unknown}, nil, 7, now); len(got) != 0 {
		t.Errorf("a run of unknown end: %+v", got)
	}
}

// A probe-killed loop stays a probe failure in both phases.
func TestRestartLoopKeepsProbeFailure(t *testing.T) {
	now := time.Now()
	events := []corev1.Event{probeWarningEvent("payments", "api-1", "Liveness probe failed: HTTP probe failed with statuscode: 404")}
	running := loopingPod(now, true, 19, 5*time.Second, time.Minute, 0)
	waiting := loopingPod(now, false, 19, 5*time.Second, time.Minute, 0)
	waiting.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	for name, pod := range map[string]corev1.Pod{"running": running, "waiting": waiting} {
		if got := analyzeStalePods([]corev1.Pod{pod}, events, 7, now); len(got) != 1 || got[0].Status != "ProbeFailure" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	stable := loopingPod(now, true, 19, 5*time.Second, time.Hour, 0)
	stable.Status.ContainerStatuses[0].RestartCount = 3
	if got := analyzeStalePods([]corev1.Pod{stable}, events, 7, now); len(got) != 0 {
		t.Errorf("a ready, stable container with an old probe event: %+v", got)
	}
}
