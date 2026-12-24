package analyzer

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func probeWarningEvent(namespace, podName, message string) corev1.Event {
	return corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: namespace},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: podName, Namespace: namespace},
		Type:           corev1.EventTypeWarning,
		Message:        message,
	}
}

func notReadyPod(namespace, name string, age time.Duration, now time.Time) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, CreationTimestamp: metav1.NewTime(now.Add(-age))},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", Ready: false, RestartCount: 1},
			},
		},
	}
}

// TestAnalyzeStalePodsUsesSuppliedWarningEventsNotLiveEvents proves
// probe-failure evidence comes entirely from the supplied filtered Warning
// Events (the exact involvedObject.kind=Pod,type=Warning evidence the
// shared informer set provides) — no Event API read is reachable from
// analyzeStalePods at all, since it is a plain function over value slices.
func TestAnalyzeStalePodsUsesSuppliedWarningEventsNotLiveEvents(t *testing.T) {
	now := time.Now()
	pod := notReadyPod("payments", "api-1", 24*time.Hour, now)
	events := []corev1.Event{probeWarningEvent("payments", "api-1", "Liveness probe failed: timeout")}

	got := analyzeStalePods([]corev1.Pod{pod}, events, 7, now)

	if len(got) != 1 || got[0].Kind != StalePodZombie {
		t.Fatalf("analyzeStalePods = %+v, want one ZOMBIE finding from the supplied probe-failure Event", got)
	}
	if got[0].Severity != "critical" {
		t.Fatalf("got severity %q, want critical — probe-failure evidence must classify immediately, no restart threshold required", got[0].Severity)
	}
}

// TestAnalyzeStalePodsWithoutMatchingEventFallsBackToRestartInference proves
// the existing dashboard fallback (high restart count, no confirmed probe
// Event) survives unchanged when PodWarningEvents simply doesn't mention
// this pod — the same "detector inference, not confirmed by Events" path
// AuditWaste's own live-Events branch produces.
func TestAnalyzeStalePodsWithoutMatchingEventFallsBackToRestartInference(t *testing.T) {
	now := time.Now()
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "payments", CreationTimestamp: metav1.NewTime(now.Add(-24 * time.Hour))},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", ReadinessProbe: &corev1.Probe{}}}},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: false, RestartCount: 15}},
		},
	}

	got := analyzeStalePods([]corev1.Pod{pod}, nil, 7, now) // no PodWarningEvents supplied at all

	if len(got) != 1 || got[0].Kind != StalePodZombie {
		t.Fatalf("analyzeStalePods = %+v, want one ZOMBIE finding via restart-count inference", got)
	}
	if got[0].Reason == "" {
		t.Fatal("expected a non-empty classifier reason")
	}
}

func TestAnalyzeStalePodsHealthyPodProducesNoFinding(t *testing.T) {
	now := time.Now()
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "payments", CreationTimestamp: metav1.NewTime(now.Add(-1 * time.Hour))},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{Name: "app", Ready: true, RestartCount: 0}},
		},
	}

	got := analyzeStalePods([]corev1.Pod{pod}, nil, 7, now)

	if len(got) != 0 {
		t.Fatalf("analyzeStalePods = %+v, want no findings for a healthy pod", got)
	}
}

// TestAnalyzeStalePodsEventFromDifferentNamespaceDoesNotMatch proves the
// per-namespace Event cache (probeFailurePodsFromEvents applied per
// namespace) stays namespace-scoped in the snapshot path, exactly like the
// live path's per-namespace event grouping.
func TestAnalyzeStalePodsEventFromDifferentNamespaceDoesNotMatch(t *testing.T) {
	now := time.Now()
	pod := notReadyPod("payments", "api-1", 24*time.Hour, now)
	events := []corev1.Event{probeWarningEvent("checkout", "api-1", "Liveness probe failed: timeout")} // different namespace, same pod name

	got := analyzeStalePods([]corev1.Pod{pod}, events, 7, now)

	// No probe-failure Event matched in "payments"; falls through to the
	// restart-threshold inference path — 1 restart is below the >10
	// threshold, so no finding at all.
	if len(got) != 0 {
		t.Fatalf("analyzeStalePods = %+v, want no finding — the Event belongs to a different namespace", got)
	}
}

func TestPendingPodRequiresSpecificBlocker(t *testing.T) {
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "lab", UID: "new"}, Status: corev1.PodStatus{Phase: corev1.PodPending}}
	ev := corev1.Event{Type: "Warning", Reason: "FailedMount", InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, UID: "old"}}
	check := func(want bool) {
		t.Helper()
		finding, ok := evaluateStalePod(pod, 0, indexPodWarnings([]corev1.Event{ev}), 7, time.Now())
		if ok != want || (ok && finding.Status != "PodStartupBlocked") {
			t.Fatalf("finding=%+v, detected=%t, want=%t", finding, ok, want)
		}
	}
	check(false)
	ev.InvolvedObject.UID = pod.UID
	check(true)
	ev.Reason = "Started"
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: corev1.PodReasonUnschedulable}}
	check(true)
	pod.Status.Conditions = nil
	pod.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "setup", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 2}}}}
	check(true)
	pod.Status.InitContainerStatuses[0].State.Terminated.ExitCode = 0
	check(false)
}

// tracePod is a production-shaped standalone pod that crash loops without
// any probe: its Python entrypoint exits 1 on every run. Kubernetes reports
// it Running, not ready, with thousands of restarts, and Waiting in
// CrashLoopBackOff, or briefly Terminated between two runs, depending on the
// moment it is observed. Its only events are BackOff and Pulled.
func tracePod(now time.Time, state corev1.ContainerState) corev1.Pod {
	ended := func(id string, ago time.Duration) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, ContainerID: "docker://" + id,
			StartedAt: metav1.NewTime(now.Add(-ago - time.Second)), FinishedAt: metav1.NewTime(now.Add(-ago))}
	}
	if state.Terminated != nil {
		state.Terminated = ended("b969453de883", 0)
	}
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "trace-lab-1796224596", Namespace: "opscart-ai-lab", UID: "uid-trace",
			CreationTimestamp: metav1.NewTime(now.Add(-30 * 24 * time.Hour))},
		Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyAlways,
			Containers: []corev1.Container{{Name: "trace", Image: "python:3.12-slim"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "trace", Ready: false, RestartCount: 4990, State: state,
			LastTerminationState: corev1.ContainerState{Terminated: ended("f51e577a1b2c", 5*time.Minute)}}}},
	}
}

// TestCrashLoopWithoutProbesIsNeverProbeFailure is the regression for a
// crash-looping pod without probes that the restart-count inference called
// a probe failure whenever a scan observed it between two runs.
func TestCrashLoopWithoutProbesIsNeverProbeFailure(t *testing.T) {
	now := time.Now()
	events := []corev1.Event{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "opscart-ai-lab"}, Type: corev1.EventTypeWarning, Reason: "BackOff",
			Message:        "Back-off restarting failed container trace in pod trace-lab-1796224596_opscart-ai-lab(uid-trace)",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "trace-lab-1796224596", Namespace: "opscart-ai-lab", UID: "uid-trace"}},
		{ObjectMeta: metav1.ObjectMeta{Namespace: "opscart-ai-lab"}, Type: corev1.EventTypeNormal, Reason: "Pulled",
			Message:        `Container image "python:3.12-slim" already present on machine`,
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: "trace-lab-1796224596", Namespace: "opscart-ai-lab", UID: "uid-trace"}},
	}
	classify := func(state corev1.ContainerState) StalePod {
		t.Helper()
		got := analyzeStalePods([]corev1.Pod{tracePod(now, state)}, events, 7, now)
		if len(got) != 1 || got[0].Kind != StalePodZombie {
			t.Fatalf("analyzeStalePods = %+v, want one active failure", got)
		}
		return got[0]
	}
	waiting := classify(corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}})
	between := classify(corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}})
	if waiting.Status != "CrashLoopBackOff" || between.Status != "Error" {
		t.Fatalf("statuses = %q (waiting), %q (between runs); want CrashLoopBackOff and Error", waiting.Status, between.Status)
	}
	if waiting.Severity != "critical" || between.Severity != "critical" {
		t.Fatalf("severities = %q, %q; want critical for both moments", waiting.Severity, between.Severity)
	}

	t.Run("not ready without a probe has no probe inference", func(t *testing.T) {
		pod := tracePod(now, corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CreateContainerConfigError"}})
		got := analyzeStalePods([]corev1.Pod{pod}, nil, 7, now)
		for _, p := range got {
			if p.Status == "ProbeFailure" {
				t.Fatalf("got %+v; a container without probes cannot be failing one", p)
			}
		}
	})
	t.Run("a completed run under OnFailure is not restarting", func(t *testing.T) {
		pod := tracePod(now, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}})
		pod.Spec.RestartPolicy = corev1.RestartPolicyOnFailure
		pod.Status.ContainerStatuses[0].State.Terminated.ExitCode = 0
		pod.Status.ContainerStatuses[0].State.Terminated.Reason = "Completed"
		for _, p := range analyzeStalePods([]corev1.Pod{pod}, nil, 7, now) {
			if p.Status == "Error" || p.Status == "ProbeFailure" {
				t.Fatalf("got %+v; a completed run that will not restart is no failure", p)
			}
		}
	})
	t.Run("a probe event still classifies between runs", func(t *testing.T) {
		pod := tracePod(now, corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}})
		pod.Spec.Containers[0].LivenessProbe = &corev1.Probe{}
		probe := probeWarningEvent("opscart-ai-lab", pod.Name, "Liveness probe failed: HTTP probe failed with statuscode: 500")
		got := analyzeStalePods([]corev1.Pod{pod}, []corev1.Event{probe}, 7, now)
		if len(got) != 1 || got[0].Status != "ProbeFailure" {
			t.Fatalf("got %+v; want ProbeFailure from the probe event", got)
		}
	})
}
