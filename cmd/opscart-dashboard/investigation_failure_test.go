package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

var evidenceNow = time.Date(2026, time.December, 18, 17, 0, 0, 0, time.UTC)

// livenessPod is a crash-looping pod whose liveness probe targets a missing
// path: the previous run started 16:50 and ended Completed with exit 0.
func livenessPod(containers ...string) *corev1.Pod {
	if len(containers) == 0 {
		containers = []string{"app"}
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-7f9c", Namespace: "payments", UID: types.UID("pod-uid-1"),
			CreationTimestamp: metav1.NewTime(evidenceNow.Add(-50 * time.Hour))},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	for i, name := range containers {
		c := corev1.Container{Name: name, Image: "registry.example/" + name + ":1.0"}
		status := corev1.ContainerStatus{Name: name, Ready: i > 0}
		if i == 0 {
			c.LivenessProbe = &corev1.Probe{
				ProbeHandler:     corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/this-path-does-not-exist", Port: intstr.FromInt32(8080)}},
				PeriodSeconds:    10,
				FailureThreshold: 3,
			}
			status.RestartCount = 1204
			status.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			status.LastTerminationState = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				Reason: "Completed", ExitCode: 0,
				StartedAt:  metav1.NewTime(evidenceNow.Add(-10 * time.Minute)),
				FinishedAt: metav1.NewTime(evidenceNow.Add(-8 * time.Minute)),
			}}
		}
		pod.Spec.Containers = append(pod.Spec.Containers, c)
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, status)
	}
	return pod
}

func kubeletPodEvent(pod *corev1.Pod, name, reason, fieldPath, message string, last time.Time) corev1.Event {
	return corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pod.Namespace, UID: types.UID(name + "-uid")},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name,
			UID: pod.UID, FieldPath: fieldPath},
		Type: corev1.EventTypeWarning, Reason: reason, Message: message, Count: 4,
		Source:        corev1.EventSource{Component: "kubelet"},
		LastTimestamp: metav1.NewTime(last),
	}
}

func rowValue(rows []investigationRow, key string) string {
	for _, row := range rows {
		if row.Key == key {
			return row.Value
		}
	}
	return "<missing>"
}

const liveness404 = "Liveness probe failed: HTTP probe failed with statuscode: 404"

func TestProbeFailureEvidence(t *testing.T) {
	pod := livenessPod()
	recent := evidenceNow.Add(-9 * time.Minute)

	t.Run("liveness probe HTTP 404 on the focus container", func(t *testing.T) {
		events := []corev1.Event{kubeletPodEvent(pod, "e1", "Unhealthy", "spec.containers{app}", liveness404, recent)}
		ev := buildFailureEvidence(store.IssueProbeFailure, pod, "app", events, true, evidenceNow)
		if ev.Headline != "Liveness probe returned HTTP 404" || ev.Title != "Probe evidence" {
			t.Fatalf("headline/title = %q / %q", ev.Headline, ev.Title)
		}
		want := map[string]string{
			"Probe type":            "Liveness",
			"Configured endpoint":   "HTTP GET /this-path-does-not-exist on port 8080",
			"Observed response":     "HTTP 404",
			"Failure threshold":     "3 consecutive failures",
			"Last observed failure": "2026-12-18 16:51:00 UTC · 9 minutes ago",
			"Occurrences":           "4",
		}
		for key, value := range want {
			if got := rowValue(ev.Rows, key); got != value {
				t.Errorf("%s = %q, want %q", key, got, value)
			}
		}
		if note := strings.Join(ev.Notes, " "); !strings.Contains(note, "does not by itself establish why") {
			t.Errorf("note must not claim a cause: %q", note)
		}
	})

	t.Run("a container with no restart or ended run is not said to have restarted", func(t *testing.T) {
		ready := livenessPod()
		ready.Status.ContainerStatuses[0] = corev1.ContainerStatus{Name: "app", Ready: false,
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(evidenceNow.Add(-time.Hour))}}}
		events := []corev1.Event{kubeletPodEvent(ready, "e1", "Unhealthy", "spec.containers{app}", liveness404, recent)}
		ev := buildFailureEvidence(store.IssueProbeFailure, ready, "app", events, true, evidenceNow)
		if note := strings.Join(ev.Notes, " "); note != "The event records the failed probe." {
			t.Errorf("zero restarts: note = %q", note)
		}
	})

	t.Run("failure threshold agrees in number", func(t *testing.T) {
		for threshold, want := range map[int32]string{1: "1 consecutive failure", 2: "2 consecutive failures", 10: "10 consecutive failures", 0: ""} {
			p := livenessPod()
			p.Spec.Containers[0].LivenessProbe.FailureThreshold = threshold
			events := []corev1.Event{kubeletPodEvent(p, "e1", "Unhealthy", "spec.containers{app}", liveness404, recent)}
			ev := buildFailureEvidence(store.IssueProbeFailure, p, "app", events, true, evidenceNow)
			if got := rowValue(ev.Rows, "Failure threshold"); got != want {
				t.Errorf("threshold %d = %q, want %q", threshold, got, want)
			}
		}
	})

	t.Run("historical failure before the latest run keeps its time and is not headlined", func(t *testing.T) {
		old := evidenceNow.Add(-3 * 24 * time.Hour)
		events := []corev1.Event{kubeletPodEvent(pod, "e1", "Unhealthy", "spec.containers{app}", liveness404, old)}
		ev := buildFailureEvidence(store.IssueProbeFailure, pod, "app", events, true, evidenceNow)
		if ev.Headline != "" || ev.Title != "Earlier probe failure" {
			t.Fatalf("historic event headlined: %q / %q", ev.Headline, ev.Title)
		}
		if got := rowValue(ev.Rows, "Last observed failure"); got != "2026-12-15 17:00:00 UTC · 3 days ago" {
			t.Errorf("timestamp = %q", got)
		}
		if note := ev.Notes[0]; !strings.Contains(note, "not evidence about the latest restart") ||
			!strings.Contains(note, "2026-12-18 16:50:00 UTC") {
			t.Errorf("note = %q", note)
		}
	})

	t.Run("pod-scoped event in a multi-container pod is not attributed", func(t *testing.T) {
		multi := livenessPod("app", "istio-proxy")
		events := []corev1.Event{kubeletPodEvent(multi, "e1", "Unhealthy", "", liveness404, recent)}
		ev := buildFailureEvidence(store.IssueProbeFailure, multi, "app", events, true, evidenceNow)
		if ev.Headline != "" || ev.Title != "Pod probe event" {
			t.Fatalf("ambiguous event attributed: %q / %q", ev.Headline, ev.Title)
		}
		if rowValue(ev.Rows, "Configured endpoint") != "<missing>" || rowValue(ev.Rows, "Last observed failure") == "" {
			t.Errorf("rows = %+v", ev.Rows)
		}
		if !strings.Contains(ev.Notes[0], "not attributed to app") {
			t.Errorf("note = %q", ev.Notes[0])
		}
	})

	t.Run("pod-scoped event in a single-container pod belongs to that container", func(t *testing.T) {
		events := []corev1.Event{kubeletPodEvent(pod, "e1", "Unhealthy", "", liveness404, recent)}
		if ev := buildFailureEvidence(store.IssueProbeFailure, pod, "app", events, true, evidenceNow); ev.Headline != "Liveness probe returned HTTP 404" {
			t.Fatalf("headline = %q", ev.Headline)
		}
	})

	t.Run("events that cannot be joined to this pod and container are not evidence", func(t *testing.T) {
		multi := livenessPod("app", "istio-proxy")
		other := kubeletPodEvent(multi, "e1", "Unhealthy", "spec.containers{istio-proxy}", liveness404, recent)
		stale := kubeletPodEvent(multi, "e2", "Unhealthy", "spec.containers{app}", liveness404, recent)
		stale.InvolvedObject.UID = "earlier-pod-with-same-name"
		notKubelet := kubeletPodEvent(multi, "e3", "Unhealthy", "spec.containers{app}", liveness404, recent)
		notKubelet.Source.Component = "custom-controller"
		ev := buildFailureEvidence(store.IssueProbeFailure, multi, "app", []corev1.Event{other, stale, notKubelet}, true, evidenceNow)
		if ev.Headline != "" || len(ev.Rows) != 0 || !strings.Contains(ev.Notes[0], "No kubelet probe failure event for app") {
			t.Fatalf("unrelated events used: %+v", ev)
		}
	})

	t.Run("missing and unreadable probe evidence", func(t *testing.T) {
		none := buildFailureEvidence(store.IssueProbeFailure, pod, "app", nil, true, evidenceNow)
		if none.Headline != "" || !strings.Contains(none.Notes[0], "one hour by default") {
			t.Errorf("no events: %+v", none)
		}
		unknown := buildFailureEvidence(store.IssueProbeFailure, pod, "app", nil, false, evidenceNow)
		if unknown.Headline != "" || !strings.Contains(unknown.Notes[0], "could not be read") {
			t.Errorf("events unavailable: %+v", unknown)
		}
	})

	t.Run("an HTTP status is read only from the kubelet's exact HTTP failure text", func(t *testing.T) {
		for _, message := range []string{
			"Liveness probe failed: Get \"http://10.0.0.1:8080/x\": context deadline exceeded (404 retries)",
			"Liveness probe failed: HTTP probe failed with statuscode: 4040",
			"Liveness probe failed: upstream said statuscode: 503",
		} {
			events := []corev1.Event{kubeletPodEvent(pod, "e1", "Unhealthy", "spec.containers{app}", message, recent)}
			ev := buildFailureEvidence(store.IssueProbeFailure, pod, "app", events, true, evidenceNow)
			if ev.Headline != "Liveness probe failed" || rowValue(ev.Rows, "Observed response") != "Not reported as an HTTP status" {
				t.Errorf("%q: headline %q response %q", message, ev.Headline, rowValue(ev.Rows, "Observed response"))
			}
		}
	})
}

func TestOOMAndImagePullEvidence(t *testing.T) {
	t.Run("OOMKilled previous run while the container now waits", func(t *testing.T) {
		pod := livenessPod()
		status := &pod.Status.ContainerStatuses[0]
		status.LastTerminationState.Terminated.Reason, status.LastTerminationState.Terminated.ExitCode = "OOMKilled", 137
		pod.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")}
		ev := buildFailureEvidence(store.IssueOOMKilled, pod, "app", nil, true, evidenceNow)
		if ev.Headline != "Previous run of app was OOMKilled" {
			t.Fatalf("headline = %q", ev.Headline)
		}
		for key, value := range map[string]string{"Exit code": "137", "Terminated at": "2026-12-18 16:52:00 UTC · 8 minutes ago",
			"Memory limit": "512Mi", "Memory request": "Not set"} {
			if got := rowValue(ev.Rows, key); got != value {
				t.Errorf("%s = %q, want %q", key, got, value)
			}
		}
		status.LastTerminationState.Terminated.Reason = "Error"
		if ev := buildFailureEvidence(store.IssueOOMKilled, pod, "app", nil, true, evidenceNow); ev.Headline != "" {
			t.Errorf("OOMKilled headline without an OOMKilled termination: %q", ev.Headline)
		}
	})

	t.Run("image pull failure names the configured image and the kubelet error", func(t *testing.T) {
		pod := livenessPod()
		pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}}
		msg := `Failed to pull image "registry.example/app:1.0": not found`
		events := []corev1.Event{kubeletPodEvent(pod, "e1", "Failed", "spec.containers{app}", msg, evidenceNow.Add(-2*time.Minute))}
		ev := buildFailureEvidence(store.IssueImagePullBackOff, pod, "app", events, true, evidenceNow)
		if ev.Headline != "Kubernetes cannot pull image registry.example/app:1.0" {
			t.Fatalf("headline = %q", ev.Headline)
		}
		if rowValue(ev.Rows, "Reported error") != msg || rowValue(ev.Rows, "Last pull failure") != "2026-12-18 16:58:00 UTC · 2 minutes ago" {
			t.Errorf("rows = %+v", ev.Rows)
		}
	})
}

func TestEvidenceWording(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Second: "0 seconds", time.Second: "1 second", 45 * time.Second: "45 seconds", time.Minute: "1 minute",
		3 * time.Hour: "3 hours", 26 * time.Hour: "1 day", 1500 * 24 * time.Hour: "1,500 days",
	} {
		if got := elapsedWords(d); got != want {
			t.Errorf("elapsedWords(%v) = %q, want %q", d, got, want)
		}
	}
	if got := whenLabel(evidenceNow.Add(time.Hour), evidenceNow); got != "2026-12-18 18:00:00 UTC" {
		t.Errorf("a future time must not read as elapsed: %q", got)
	}
	if got := countLabel(int32(1204)); got != "1,204" {
		t.Errorf("countLabel = %q", got)
	}
}

// renderProbePage renders the live page for livenessPod with the given scan severity.
func renderProbePage(t *testing.T, severity string, active bool) string {
	t.Helper()
	pod := livenessPod()
	event := kubeletPodEvent(pod, "e1", "Unhealthy", "spec.containers{app}", liveness404, time.Now().Add(-9*time.Minute))
	pod.Status.ContainerStatuses[0].LastTerminationState.Terminated.StartedAt = metav1.NewTime(time.Now().Add(-10 * time.Minute))
	srv := newTestServer()
	srv.logsEnabled = true
	clientset := fake.NewSimpleClientset(pod, &event)
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return clientset, nil }
	if active {
		srv.getState(bogusClusterCtx).scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{{
			Name: pod.Name, Namespace: pod.Namespace, Kind: analyzer.StalePodZombie, Status: "ProbeFailure",
			Severity: severity, RestartCount: 1204}}}}
	}
	req := httptest.NewRequest(http.MethodGet, "/investigate?cluster="+bogusClusterCtx+"&ns=payments&pod="+pod.Name+"&type=probe_failure", nil)
	rec := httptest.NewRecorder()
	srv.handleInvestigationPage(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	return rec.Body.String()
}

func TestInvestigationFailureSummaryPage(t *testing.T) {
	body := renderProbePage(t, "high", true)
	intel := body[strings.Index(body, `id="opscart-intelligence"`):strings.Index(body, `id="inv-evidence-tabs"`)]
	details := body[strings.Index(body, `class="inv-stack"`):strings.Index(body, `id="opscart-intelligence"`)]
	probes := body[strings.Index(body, `id="inv-panel-spec"`):strings.Index(body, `id="inv-panel-blast"`)]

	// OpsCart Intelligence leads with the engine's primary finding; the
	// probe evidence stays with the configured probes as evidence, not as a
	// second explanation.
	for _, want := range []string{
		`<h3 class="inv-intel-headline" id="inv-intel-headline">Container app exits with code 0</h3>`,
		`<b>Liveness probe failing (HTTP 404)</b>`,
		`<a href="#inv-events-title">Liveness HTTP 404</a>`,
	} {
		if !strings.Contains(intel, want) {
			t.Errorf("Intelligence panel missing %s", want)
		}
	}
	if strings.Contains(body, "inv-failure-title") || strings.Contains(body, "Recommended check") {
		t.Error("the generic failure card or recommended check is still rendered")
	}
	for _, want := range []string{
		`<h3 id="inv-evidence-title">Probe evidence</h3>`,
		`<span class="inv-scope-key">Configured endpoint</span><span class="inv-scope-value">HTTP GET /this-path-does-not-exist on port 8080</span>`,
	} {
		if !strings.Contains(probes, want) {
			t.Errorf("Resources & probes missing %s", want)
		}
	}
	if !strings.Contains(details, `<span class="inv-scope-key">Restarts</span><span class="inv-scope-value">1,204</span>`) {
		t.Error("Current observation missing the restart count")
	}
	if strings.Count(body, `id="inv-evidence-title"`) != 1 {
		t.Error("the failure evidence is not shown exactly once")
	}
	describe := `data-copy="kubectl describe pod &#39;api-7f9c&#39; -n &#39;payments&#39; --context `
	if n := strings.Count(body, describe); n != 1 {
		t.Errorf("describe command appears %d times on the page, want 1", n)
	}
	if !strings.Contains(body, `data-sev="High"><span class="inv-sr">Severity: </span>High</span>`) {
		t.Error("the high severity is not in the heading")
	}
	if strings.Contains(body, ">Critical<") {
		t.Error("a high finding must not be labelled Critical")
	}
	if !strings.Contains(body, "app · 1,204 restarts") || !strings.Contains(body, "On-demand · Not stored") {
		t.Error("log viewer labels missing")
	}
	if strings.Contains(body, "Live preview") {
		t.Error("log viewer must not claim a live preview")
	}
}

func TestInvestigationSeverityStates(t *testing.T) {
	if body := renderProbePage(t, "", false); !strings.Contains(body, `data-sev="Unknown"`) ||
		!strings.Contains(body, ">Severity unknown</span>") || strings.Contains(body, ">Critical<") {
		t.Error("without an active finding or record, severity must be unknown, not Critical")
	}
	if body := renderProbePage(t, "", true); !strings.Contains(body, `data-sev="Critical"`) {
		t.Error("an empty scan severity keeps the War Room's legacy critical rule")
	}
	recorded := investigationPageData{RecordedSeverity: "medium"}
	if recorded.SeverityLabel() != "Medium" || !recorded.SeverityRecorded() {
		t.Errorf("recorded severity = %q / %v", recorded.SeverityLabel(), recorded.SeverityRecorded())
	}
	live := investigationPageData{Severity: "high", RecordedSeverity: "critical"}
	if live.SeverityLabel() != "High" || live.SeverityRecorded() {
		t.Error("the active finding's severity outranks the record")
	}
}
