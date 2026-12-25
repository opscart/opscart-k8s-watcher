package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// restartedPod runs again after a run, trace-1-11, that exited 1.
func restartedPod(ready bool) *corev1.Pod {
	pod := fixturePod("lab", "trace-1", "uid-trace-1", nil, corev1.Container{Name: "trace", Image: "python:3.12-slim"})
	s := kubeRunningStatus("trace", ready, time.Minute, 12)
	s.LastTerminationState = corev1.ContainerState{Terminated: endedRun("Error", 1, 2*time.Minute, 110*time.Second, "trace-1-11")}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{s}
	return pod
}

// A previous run's failure leads the panel after the container restarted. The
// panel says whose failure it is, what Kubernetes reports now, and that
// neither continuation nor cause is shown.
func TestSelectedPreviousRunPanel(t *testing.T) {
	const reported = "cannot open pilot roster: connection refused"
	for _, ready := range []bool{true, false} {
		pod := restartedPod(ready)
		h := singleCluster(t, pod)
		h.data = localLog("harbour desk open", "ERROR "+reported)
		form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
		v := decodeView(t, h.post("lab", form, nil))
		if v.Primary == nil || v.Primary.Code != string(investigation.FindingApplicationFailure) || !viewHasFinding(&v, "container_exits_nonzero") {
			t.Fatalf("ready %v: primary %+v others %+v", ready, v.Primary, v.Others)
		}
		text := panelText(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
		state := "has since restarted and is running but not ready"
		if ready {
			state = "has since restarted and is running and ready"
		}
		for _, want := range []string{"From logs", reported, "Reported by the previous run", state, "does not show whether the failure continues",
			"Not established: whether this failure caused the restarts", "Exit code 1", "12 restarts"} {
			if !strings.Contains(text, want) {
				t.Errorf("ready %v: panel lacks %q: %s", ready, want, text)
			}
		}
	}
}

// The newer run's own log keeps its own diagnosis, without the note.
func TestSelectedCurrentRunPanel(t *testing.T) {
	pod := restartedPod(false)
	h := singleCluster(t, pod)
	h.data = localLog("harbour desk open", "ERROR cannot open pilot roster: connection refused")
	form := analysisForm(pod, "Pod/trace-1", "trace", "current", "containerd://app-now")
	form.Set("container_id", pod.Status.ContainerStatuses[0].ContainerID)
	text := panelText(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
	if !strings.Contains(text, "cannot open pilot roster") || strings.Contains(text, "Reported by the previous run") {
		t.Errorf("panel: %s", text)
	}
}

// Another restart while the previous run's log is read moves "previous" to a
// different run: the content is discarded, not attributed.
func TestSelectedPreviousRunRestartsDuringRead(t *testing.T) {
	pod := restartedPod(false)
	h := newLocalHarness(t, map[string][]runtime.Object{"lab": {pod}}, map[string]*corev1.Pod{"lab": pod})
	h.data, h.during = localLog("ERROR cannot open pilot roster: connection refused"), restartDuringRead(pod)
	v := decodeView(t, h.post("lab", analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil))
	if v.Logs.Outcome != "unattributed" || v.Logs.Analyzed || strings.Contains(viewJSON(v), "pilot roster") {
		t.Fatalf("logs %+v", v.Logs)
	}
}

// What OpsCart keeps for itself about a repeated failure is in no response.
func TestRepeatedFailureResponse(t *testing.T) {
	pod := restartedPod(false)
	h := singleCluster(t, pod)
	var lines []string
	for range 4 {
		lines = append(lines, "WARN cannot connect to buoy-map.harbour.svc:8443 password="+logSentinel+": connection refused")
	}
	h.data = localLog(lines...)
	form := analysisForm(pod, "Pod/trace-1", "trace", "current", pod.Status.ContainerStatuses[0].ContainerID)
	w := h.post("lab", form, nil)
	v := decodeView(t, w)
	if v.Primary == nil || v.Primary.Code != string(investigation.FindingApplicationFailure) {
		t.Fatalf("primary %+v", v.Primary)
	}
	panel := h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String()
	for _, body := range []string{w.Body.String(), panel} {
		if strings.Contains(body, logSentinel) {
			t.Error("the response shows a credential")
		}
	}
	for _, internal := range []string{"Unmarked", "Repeated", "LastAt", "Inner"} {
		if strings.Contains(w.Body.String(), `"`+internal+`"`) {
			t.Errorf("internal field %s is in the response", internal)
		}
	}
	if !strings.Contains(panelText(panel), "reported 4 times in the lines read, and no later line reports it working") {
		t.Errorf("panel: %s", panelText(panel))
	}
}
