package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
)

// A crash loop keeps one container, one strip and one identity through every
// state a scan can observe. Only the waiting state did before (S4).
func TestAttributionIsStableAcrossCrashLoopStates(t *testing.T) {
	selector, exit := "", map[string]string{"waiting": "Last exit code 2:bad", "terminated": "Exit code 2:bad", "running": "Last exit code 2:bad"}
	for _, names := range [][]string{{"app"}, {istioProxyContainerName, "app"}, {"app", istioProxyContainerName}} {
		for _, state := range []string{"waiting", "terminated", "running"} {
			t.Run(strings.Join(names, "+")+"/"+state, func(t *testing.T) {
				var statuses []corev1.ContainerStatus
				for _, name := range names {
					if name == "app" {
						statuses = append(statuses, choiceStatus("app", state))
					} else {
						statuses = append(statuses, healthy(name))
					}
				}
				h, scan, _ := newChoiceHarness(t, names, statuses...)
				if selector == "" {
					selector = h.selector
				}
				issue := collectWarRoomIssues(scan, 0)[0]
				if h.selector != selector || issue.Container != "" || store.CanonicalIssueType(issue.Type) != store.IssueCrashLoop {
					t.Fatalf("identity changed: %s %q %s", h.selector, issue.Container, issue.Type)
				}
				ready := "Not ready:warn"
				if state == "running" {
					ready = "Ready:good"
				}
				if got, want := factValues(scanStatusFacts(scan, issue)), "5 restarts:warn | "+exit[state]+" | "+ready; got != want {
					t.Errorf("strip %q, want %q", got, want)
				}
				if _, container, err := resolveAILogSignalsTarget(scan, "prod", h.srv.db, h.selector); err != nil || container != "app" {
					t.Errorf("log signals target %q: %v", container, err)
				}
				details := strings.Join(previewDetails(h.preview(t).Items), "\n")
				wantRun := "container=app; run=previous;"
				if state == "terminated" {
					wantRun = "container=app; run=current;" // the run that just ended
				}
				for _, want := range []string{"target_container=app", "container=app; ready=", "current_state=" + state, wantRun} {
					if !strings.Contains(details, want) {
						t.Errorf("evidence lacks %q:\n%s", want, details)
					}
				}
			})
		}
	}
}

// Every consumer treats a finding of several containers as unattributed.
func TestSeveralContainersStayAmbiguous(t *testing.T) {
	h, scan, _ := newChoiceHarness(t, []string{"app", "worker"}, choiceStatus("app", "running"), choiceStatus("worker", "terminated"))
	if facts := scanStatusFacts(scan, collectWarRoomIssues(scan, 0)[0]); facts != nil {
		t.Errorf("strip of an unestablished container: %v", facts)
	}
	if _, _, err := resolveAILogSignalsTarget(scan, "prod", h.srv.db, h.selector); !errors.Is(err, errAILogSignalsTargetUnknown) {
		t.Errorf("log signals: %v", err)
	}
	if details := strings.Join(previewDetails(h.preview(t).Items), "\n"); h.reads != 0 || !strings.Contains(details, "target_container=unknown; matching_container_count=2") {
		t.Errorf("reads=%d evidence:\n%s", h.reads, details)
	}
}

// An attribution holds only for the pod instance it was made for and a
// container that instance has.
func TestAttributionIsValidatedAgainstThePod(t *testing.T) {
	pod := meshPod([]corev1.Container{{Name: "app"}, {Name: "worker"}}, healthy("app"), choiceStatus("worker", "waiting"))
	containers := buildWarRoomAIContainerEvidence(pod)
	for name, tc := range map[string]struct {
		attribution analyzer.ContainerAttribution
		want        string
		count       int
	}{
		"same pod":          {analyzer.ContainerAttribution{PodUID: pod.UID, Containers: []string{"app"}}, "app", 1},
		"another pod":       {analyzer.ContainerAttribution{PodUID: "replaced", Containers: []string{"app"}}, "", 0},
		"missing container": {analyzer.ContainerAttribution{PodUID: pod.UID, Containers: []string{"gone"}}, "", 0},
		// The container left is not the answer when one of two is gone.
		"one of two missing": {analyzer.ContainerAttribution{PodUID: pod.UID, Containers: []string{"app", "gone"}}, "", 2},
		"none qualified":     {analyzer.ContainerAttribution{PodUID: pod.UID}, "", 0},
	} {
		got, known, count := warRoomAITargetContainer(string(pod.UID), containers, warRoomIssue{Type: store.IssueCrashLoop, Attribution: &tc.attribution})
		if got.name != tc.want || known != (tc.want != "") || count != tc.count {
			t.Errorf("%s: %q known=%v count=%d", name, got.name, known, count)
		}
	}
}

// A pod replaced after the scan contributes no log, even when the scan's own
// pod evidence is missing.
func TestReplacedPodLogIsNotRead(t *testing.T) {
	h, scan, pod := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "running"))
	scan.aiPodEvidence = nil
	next := pod.DeepCopy()
	next.UID = "replacement"
	if err := h.client.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), next, next.Namespace); err != nil {
		t.Fatal(err)
	}
	if details := strings.Join(previewDetails(h.preview(t).Items), "\n"); h.reads != 0 || !strings.Contains(details, "pod_replaced_since_scan") {
		t.Errorf("reads=%d evidence:\n%s", h.reads, details)
	}
}
