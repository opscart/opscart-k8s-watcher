package main

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Whether a run completed startup is read from the status of that very run,
// or from kubelet events within it, and only where a probe decides it.
func TestStartupState(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	yes, no := true, false
	probe := httpProbe("/ready", intstr.FromInt32(8080), 3)
	probe.PeriodSeconds, probe.TimeoutSeconds = 10, 1
	const current, previous = "containerd://app-now", "containerd://app-prev"
	event := func(reason, component, message string, beforeEnd time.Duration) func(*corev1.Pod) []corev1.Event {
		return func(pod *corev1.Pod) []corev1.Event {
			e := podEventFor(pod, "ev", "Warning", reason, component, "spec.containers{app}", message, 1, 0)
			e.LastTimestamp = metav1.NewTime(now.Add(-2*time.Minute - beforeEnd))
			e.FirstTimestamp = e.LastTimestamp
			return []corev1.Event{e}
		}
	}
	const failed, killed = "Startup probe failed: connection refused", "Container app failed startup probe, will be restarted"
	for name, tc := range map[string]struct {
		run                string
		startup, readiness bool
		ready              bool
		started            *bool
		events             func(*corev1.Pod) []corev1.Event
		want               logsignal.StartupState
	}{
		"started by its startup probe":           {run: current, startup: true, started: &yes, want: logsignal.StartupComplete},
		"not started yet":                        {run: current, startup: true, started: &no, want: logsignal.StartupIncomplete},
		"ready by its readiness probe":           {run: current, readiness: true, ready: true, started: &yes, want: logsignal.StartupComplete},
		"unready says nothing of startup":        {run: current, readiness: true, started: &yes, want: logsignal.StartupUnknown},
		"without a probe ready says nothing":     {run: current, ready: true, started: &yes, want: logsignal.StartupUnknown},
		"the current status is not the last run": {run: previous, startup: true, readiness: true, ready: true, started: &yes, want: logsignal.StartupUnknown},
		"killed by its startup probe":            {run: previous, startup: true, started: &yes, events: event("Killing", "kubelet", killed, 0), want: logsignal.StartupIncomplete},
		"startup probe failed as it ended":       {run: previous, startup: true, events: event("Unhealthy", "kubelet", failed, 4*time.Second), want: logsignal.StartupIncomplete},
		"startup probe failed long before":       {run: previous, startup: true, events: event("Unhealthy", "kubelet", failed, 40*time.Second), want: logsignal.StartupUnknown},
		"event of an earlier run":                {run: previous, startup: true, events: event("Killing", "kubelet", killed, 10*time.Minute), want: logsignal.StartupUnknown},
		"event not from the kubelet":             {run: previous, startup: true, events: event("Killing", "someone", killed, 0), want: logsignal.StartupUnknown},
		"killed for liveness":                    {run: previous, startup: true, events: event("Killing", "kubelet", "Container app failed liveness probe, will be restarted", 0), want: logsignal.StartupUnknown},
		"another run":                            {run: "containerd://app-old", startup: true, started: &no, want: logsignal.StartupUnknown},
		"run not identified":                     {startup: true, started: &no, want: logsignal.StartupUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			pod, _, _ := evalPod("unready", now)
			c, s := &pod.Spec.Containers[0], &pod.Status.ContainerStatuses[0]
			c.ReadinessProbe = nil
			if tc.readiness {
				c.ReadinessProbe = probe
			}
			if tc.startup {
				c.StartupProbe = probe
			}
			s.Ready, s.Started = tc.ready, tc.started
			s.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{ExitCode: 1, ContainerID: previous,
				StartedAt: metav1.NewTime(now.Add(-3 * time.Minute)), FinishedAt: metav1.NewTime(now.Add(-2 * time.Minute))}
			ev := kubernetesEvidence{pod: pod}
			if tc.events != nil {
				ev.events = tc.events(pod)
			}
			if got := startupState(ev, localLogRead{container: "app", containerID: tc.run}, c); got != tc.want {
				t.Fatalf("%v, want %v", got, tc.want)
			}
		})
	}
}
