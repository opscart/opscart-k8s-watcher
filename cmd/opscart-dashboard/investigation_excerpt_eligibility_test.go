package main

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// newReadyHarness serves a finding for a container that is by now running and
// ready, without a restart, unless change says otherwise.
func newReadyHarness(t *testing.T, log string, change func(*corev1.Pod) []corev1.Event) *evidenceHarness {
	t.Helper()
	h, _, scanned := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
	h.readLog = func(*corev1.PodLogOptions) string { return stampedLog(log) }
	pod := scanned.DeepCopy()
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", true, 24*time.Hour, 0)}
	if change != nil {
		for _, e := range change(pod) {
			if _, err := h.client.CoreV1().Events(pod.Namespace).Create(context.Background(), &e, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := h.client.CoreV1().Pods(pod.Namespace).Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	return h
}

func logEvidence(t *testing.T, r evidencePreviewResponse) string {
	t.Helper()
	for _, item := range r.Items {
		if item.Type == string(aianalysis.EvidenceLogExcerpt) || item.Summary == "Container log availability" {
			return item.Details
		}
	}
	t.Fatalf("no log evidence in %+v", r.Items)
	return ""
}

func unhealthyEvent(pod *corev1.Pod, at time.Time) corev1.Event {
	e := podEventFor(pod, "ev-ready", "Warning", "Unhealthy", "kubelet", "spec.containers{app}", "Readiness probe failed: HTTP probe failed with statuscode: 503", 4, 0)
	e.Name, e.FirstTimestamp, e.LastTimestamp = "ev-ready", metav1.NewTime(at), metav1.NewTime(at)
	return e
}

// An isolated error of a container that works is disclosed only when the
// operator asks for that log, or when Kubernetes shows a recent problem.
func TestIsolatedErrorsOfAReadyContainer(t *testing.T) {
	const isolated = "INFO serving\nERROR failed to load report: timeout\nINFO processed order"
	const text = "failed to load report: timeout"
	repeated := "INFO serving\n" + strings.Repeat("ERROR failed to connect to orders-queue:5672: connection refused\n", 4)
	restarted := func(ago time.Duration) func(*corev1.Pod) []corev1.Event {
		return func(pod *corev1.Pod) []corev1.Event {
			pod.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 2, FinishedAt: metav1.NewTime(time.Now().Add(-ago))}
			return nil
		}
	}
	probed := func(ago time.Duration) func(*corev1.Pod) []corev1.Event {
		return func(pod *corev1.Pod) []corev1.Event { return []corev1.Event{unhealthyEvent(pod, time.Now().Add(-ago))} }
	}
	for _, tc := range []struct {
		name, log string
		change    func(*corev1.Pod) []corev1.Event
		fields    url.Values
		want      string
	}{
		{"isolated", isolated, nil, nil, "observed=only_isolated_failures_in_ready_container"},
		{"restarted long ago", isolated, restarted(48 * time.Hour), nil, "observed=only_isolated_failures_in_ready_container"},
		{"probe failed long ago", isolated, probed(48 * time.Hour), nil, "observed=only_isolated_failures_in_ready_container"},
		{"restarted recently", isolated, restarted(5 * time.Minute), nil, text},
		{"probe failed recently", isolated, probed(5 * time.Minute), nil, text},
		{"not ready", isolated, func(pod *corev1.Pod) []corev1.Event { pod.Status.ContainerStatuses[0].Ready = false; return nil }, nil, text},
		{"kept failing", repeated, nil, nil, "connection refused"},
		{"chosen container", isolated, nil, url.Values{"container": {"app"}, "run": {"current"}}, text},
		{"followed by a success", "ERROR failed to connect broker: timeout\nINFO broker reconnected after 2 attempts", func(pod *corev1.Pod) []corev1.Event { pod.Status.ContainerStatuses[0].Ready = false; return nil }, nil, "observed=failures_followed_by_success_or_handled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReadyHarness(t, tc.log, tc.change)
			fields := url.Values{"issue": {h.selector}}
			for k, v := range tc.fields {
				fields[k] = v
			}
			got := logEvidence(t, h.previewFor(t, fields))
			if !strings.Contains(got, tc.want) || strings.HasPrefix(tc.want, "observed=") && strings.Contains(got, "\n") {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if h.reads != 1 || h.provider.callCount() != 0 {
				t.Errorf("%d log reads and %d provider calls for a preview", h.reads, h.provider.callCount())
			}
		})
	}
}
