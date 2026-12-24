package main

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func probePod(statuses ...corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "checkout-5d8f7c9b6-xk2lp", Namespace: "shop"},
		Status:     corev1.PodStatus{ContainerStatuses: statuses},
	}
}

func running(name string, ready bool, restarts int32) corev1.ContainerStatus {
	return corev1.ContainerStatus{Name: name, Ready: ready, RestartCount: restarts, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
}

// A probe event is pod-scoped. The finding's own container wins; otherwise a
// target is chosen only when exactly one container is unready, because
// guessing between several would send the operator to the wrong logs.
func TestProbeInvestigationContainerSelection(t *testing.T) {
	tests := []struct {
		name     string
		pod      *corev1.Pod
		selected string
		want     string
	}{
		{"explicit container is kept", probePod(running("app", false, 0), running("sidecar", false, 0)), "sidecar", "sidecar"},
		{"explicit container beats a single unready one", probePod(running("app", false, 0), running("sidecar", true, 0)), "sidecar", "sidecar"},
		{"single unready container is inferred", probePod(running("app", false, 0), running("sidecar", true, 0)), "", "app"},
		{"several unready containers are ambiguous", probePod(running("app", false, 0), running("sidecar", false, 0)), "", ""},
		{"all ready: nothing to point at", probePod(running("app", true, 0), running("sidecar", true, 0)), "", ""},
		{"explicit container the pod lacks is not replaced", probePod(running("app", false, 0)), "missing", ""},
		{"no container statuses yet", probePod(), "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := probeInvestigationContainer(tt.pod, tt.selected); got != tt.want {
				t.Fatalf("probeInvestigationContainer(selected=%q) = %q, want %q", tt.selected, got, tt.want)
			}
		})
	}
}

func TestProbeInvestigationHints(t *testing.T) {
	titles := func(hints []investigationHint) []string {
		var out []string
		for _, h := range hints {
			out = append(out, h.Title)
		}
		return out
	}
	const inspect, current, previous = "Check the probe failure event", "Inspect current container logs", "Inspect the previous container run"

	t.Run("running but unready container: current logs first", func(t *testing.T) {
		hints := probeInvestigationHints(probePod(running("app", false, 4)), "app")
		if got := titles(hints); len(got) != 2 || got[0] != current || got[1] != inspect {
			t.Fatalf("hints = %v", got)
		}
		if hints[0].Command != "kubectl logs 'checkout-5d8f7c9b6-xk2lp' -n 'shop' -c 'app'" {
			t.Errorf("command = %q", hints[0].Command)
		}
	})
	t.Run("restarted container that is not running: previous run", func(t *testing.T) {
		waiting := corev1.ContainerStatus{Name: "app", RestartCount: 2, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}
		hints := probeInvestigationHints(probePod(waiting), "app")
		if got := titles(hints); len(got) != 2 || got[0] != inspect || got[1] != previous {
			t.Fatalf("hints = %v", got)
		}
		if !strings.HasSuffix(hints[1].Command, "-c 'app' --previous") {
			t.Errorf("command = %q", hints[1].Command)
		}
	})
	t.Run("never restarted and not running: only the event check", func(t *testing.T) {
		waiting := corev1.ContainerStatus{Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}
		if got := titles(probeInvestigationHints(probePod(waiting), "app")); len(got) != 1 || got[0] != inspect {
			t.Fatalf("hints = %v", got)
		}
	})
	t.Run("no identified target: only the event check, and never another container's logs", func(t *testing.T) {
		hints := probeInvestigationHints(probePod(running("app", false, 3)), "")
		if got := titles(hints); len(got) != 1 || got[0] != inspect {
			t.Fatalf("hints = %v", got)
		}
		if hints[0].Command != "kubectl describe pod 'checkout-5d8f7c9b6-xk2lp' -n 'shop'" {
			t.Errorf("command = %q", hints[0].Command)
		}
	})
}
