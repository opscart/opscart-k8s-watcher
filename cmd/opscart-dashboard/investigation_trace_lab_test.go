package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// traceLabHarness serves the production page, log viewer and local analysis
// handlers for the trace-lab reproduction, with a scan produced by the real
// classifier from the same pod and events, a kubelet-shaped log reader and
// a SQLite incident store. Everything the server logs is captured.
type traceLabHarness struct {
	srv    *server
	client *fake.Clientset
	dbPath string
	reads  int
	logged *bytes.Buffer
}

func newTraceLabHarness(t *testing.T, state traceLabState, contexts map[string]string) *traceLabHarness {
	t.Helper()
	now := time.Now().UTC()
	pod := traceLabPod(now, state)
	events := traceLabEvents(pod)
	srv, fx := newIncidentFixture(t, "opscart")
	h := &traceLabHarness{srv: srv, dbPath: fx.path, logged: &bytes.Buffer{}}
	h.client = fake.NewSimpleClientset(pod, &events[0], &events[1])
	h.client.PrependReactor("list", "events", invEventsByField(h.client))
	srv.logsEnabled = true
	srv.kubectlContexts = contexts
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return h.client, nil }
	srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: traceLabTraceback(),
		traceNextRun: []byte(stamped("INFO starting trace"))}, func(bool) { h.reads++ })
	h.scan(t, now, state)
	previous := log.Writer()
	log.SetOutput(h.logged)
	t.Cleanup(func() { log.SetOutput(previous) })
	return h
}

// scan classifies the pod as the dashboard's analysis does, publishes the
// result and records its incidents as a scan would.
func (h *traceLabHarness) scan(t *testing.T, now time.Time, state traceLabState) {
	t.Helper()
	pod := traceLabPod(now, state)
	audit := analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: traceLabEvents(pod)}, 7, now)
	scan := &clusterScan{report: &models.CloudCostReport{Timestamp: now, ClusterName: "opscart"}, wasteAudit: audit}
	setReporting(h.srv, "opscart", scan, now)
	for _, issue := range collectWarRoomIssues(scan, 0) {
		upsertIncidents(t, h.srv.db, "opscart", store.IncidentData{Fingerprint: store.PodFingerprint(issue.Namespace, issue.Resource, issue.Type),
			Namespace: issue.Namespace, Resource: issue.Resource, IssueType: issue.Type, Severity: issue.Severity})
	}
}

// moveTo changes what Kubernetes reports for the pod, as the kubelet does
// between two page interactions.
func (h *traceLabHarness) moveTo(t *testing.T, state traceLabState) {
	t.Helper()
	pod := traceLabPod(time.Now().UTC(), state)
	if err := h.client.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), pod, traceLabNS); err != nil {
		t.Fatal(err)
	}
}

func (h *traceLabHarness) page(t *testing.T, issueType string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/investigate?pod="+traceLabName+"&ns="+traceLabNS+"&type="+issueType+"&cluster=opscart&from=warroom", nil)
	w := httptest.NewRecorder()
	h.srv.handleInvestigationPage(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("page status %d: %s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

func (h *traceLabHarness) viewer(run, execution string) *httptest.ResponseRecorder {
	q := url.Values{"cluster": {"opscart"}, "ns": {traceLabNS}, "pod": {traceLabName}, "type": {store.IssueCrashLoop},
		"container": {"trace"}, "previous": {map[string]string{"previous": "true", "current": "false"}[run]}}
	if execution != "" {
		q.Set("execution", execution)
	}
	w := httptest.NewRecorder()
	h.srv.handleInvestigationLogs(w, httptest.NewRequest(http.MethodGet, "/api/investigation/logs?"+q.Encode(), nil))
	return w
}

func (h *traceLabHarness) analyze(issueType, run, containerID, accept string) *httptest.ResponseRecorder {
	form := url.Values{"type": {issueType}, "ns": {traceLabNS}, "pod": {traceLabName}, "pod_uid": {traceLabUID},
		"workload": {"Pod/" + traceLabName}, "container": {"trace"}, "run": {run}, "container_id": {containerID}}
	req := httptest.NewRequest(http.MethodPost, localAnalysisPath+"?cluster=opscart", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.com")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	h.srv.handleLocalLogAnalysis(w, req)
	return w
}

type viewerAnswer struct {
	Source, Execution, Logs, Error, Reason string
	Moved                                  bool
}

func decodeViewer(t *testing.T, w *httptest.ResponseRecorder) viewerAnswer {
	t.Helper()
	var a viewerAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatalf("viewer answer %d %q: %v", w.Code, w.Body.String(), err)
	}
	return a
}

// TestTraceLabIssueIdentity follows trace-lab's issue identity from the
// classifier to the Evidence page and the local analysis target check. It
// reproduces the live report: a scan that observed the pod between two runs
// listed it as a probe failure, although it defines no probe.
func TestTraceLabIssueIdentity(t *testing.T) {
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	issues := collectWarRoomIssues(h.srv.getState("opscart").scan, 0)
	if len(issues) != 1 || issues[0].Type != store.IssueCrashLoop || issues[0].Severity != "critical" {
		t.Fatalf("War Room issues = %+v, want one critical crash_loop", issues)
	}
	if href := warRoomIssueURL(issues[0], "opscart"); !strings.Contains(href, "type=crash_loop") {
		t.Fatalf("investigation URL %q", href)
	}

	t.Run("a stale probe_failure link", func(t *testing.T) {
		body := h.page(t, store.IssueProbeFailure)
		for _, want := range []string{
			`data-stale-finding`,
			`This Probe Failure finding is not in OpsCart's latest scan.</strong>`,
			`<a href="/investigate?pod=` + traceLabName + `&amp;ns=` + traceLabNS + `&amp;type=crash_loop&amp;cluster=opscart&amp;from=warroom">CrashLoopBackOff</a>`,
			"trace defines no readiness, liveness or startup probe, so Kubernetes has no probe of it that can fail.",
			"This finding is not in OpsCart&#39;s latest scan, so OpsCart does not read this pod&#39;s logs for it.",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("page missing %s", want)
			}
		}
		for _, absent := range []string{`id="inv-log-load"`, `id="inv-intel-run"`, "Probe type", "Configured endpoint"} {
			if strings.Contains(body, absent) {
				t.Errorf("stale page offers %s", absent)
			}
		}
		w := h.analyze(store.IssueProbeFailure, "current", traceLatestRun, "")
		if w.Code != http.StatusNotFound || decodeViewer(t, w).Reason != "finding_inactive" || h.reads != 0 {
			t.Fatalf("stale analysis %d %s reads=%d", w.Code, w.Body.String(), h.reads)
		}
	})

	t.Run("the current crash_loop investigation", func(t *testing.T) {
		body := h.page(t, store.IssueCrashLoop)
		if strings.Contains(body, "data-stale-finding") || strings.Contains(body, "Probe evidence") {
			t.Fatal("the active finding is shown as stale or with probe evidence")
		}
		for _, want := range []string{
			`<option id="inv-log-current" value="current" selected>`,
			`data-default="current" data-current-execution="` + executionToken(traceLabUID, traceLatestRun) + `"`,
			`data-current-label="Current run · exited `, `data-previous-label="Previous run · exited `,
			`data-run="current" data-container-id="` + traceLatestRun + `" selected>`,
			`data-log-jump="current">View current container logs ↓</a>`,
			`data-copy="kubectl describe pod &#39;` + traceLabName + `&#39; -n &#39;` + traceLabNS + `&#39; --context &#39;opscart&#39;"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("page missing %s", want)
			}
		}
		if h.reads != 0 {
			t.Fatalf("the page read %d logs", h.reads)
		}
	})
}

// TestTraceLabRunSelection covers run selection across what Kubernetes
// reports as the investigation proceeds, for the log viewer and the local
// analysis: reads are bound to an execution, never to another one.
func TestTraceLabRunSelection(t *testing.T) {
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	latest := executionToken(traceLabUID, traceLatestRun)

	// The older run's log was removed: the kubelet's error text is no log.
	w := h.viewer("previous", executionToken(traceLabUID, traceOlderRun))
	if a := decodeViewer(t, w); w.Code != http.StatusConflict || a.Reason != "log_unavailable" || a.Logs != "" ||
		a.Error != "Kubernetes no longer retains this run's log" {
		t.Fatalf("older run: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "docker://") || strings.Contains(w.Body.String(), "unable to retrieve") {
		t.Fatalf("the runtime error is disclosed: %s", w.Body.String())
	}
	v := decodeView(t, h.analyze(store.IssueCrashLoop, "previous", traceOlderRun, ""))
	if v.Logs.Outcome != "unavailable" || v.Logs.Analyzed || v.Logs.Lines != 0 || v.Logs.Recognized != 0 || len(v.App) != 0 {
		t.Fatalf("older run analysis %+v", v.Logs)
	}
	panel := h.analyze(store.IssueCrashLoop, "previous", traceOlderRun, "text/html").Body.String()
	if !strings.Contains(panel, "Kubernetes retains no log for the selected run, so nothing was analyzed.") ||
		strings.Contains(panel, "examined") || strings.Contains(panel, "unable to retrieve") {
		t.Fatalf("older run panel:\n%s", panelText(panel))
	}

	// The latest run, as the page listed it.
	if a := decodeViewer(t, h.viewer("current", latest)); a.Source != "current" || a.Moved || !strings.Contains(a.Logs, "TypeError") {
		t.Fatalf("latest run: %+v", a)
	}
	if v := decodeView(t, h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")); !v.Logs.Analyzed ||
		v.Logs.Run != "current" || v.Logs.ContainerID != traceLatestRun || v.Logs.Lines != 5 {
		t.Fatalf("latest run analysis %+v", v.Logs)
	}

	// It ends and the container waits: the same execution, now the previous run.
	h.moveTo(t, traceWaiting)
	if a := decodeViewer(t, h.viewer("current", latest)); a.Source != "previous" || !a.Moved || !strings.Contains(a.Logs, "TypeError") {
		t.Fatalf("waiting, selected run: %+v", a)
	}
	if w := h.viewer("current", ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "waiting to restart") {
		t.Fatalf("waiting, unbound current read: %d %s", w.Code, w.Body.String())
	}
	if v := decodeView(t, h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")); v.Logs.Run != "previous" ||
		v.Logs.ContainerID != traceLatestRun || v.Logs.Lines != 5 {
		t.Fatalf("waiting analysis %+v", v.Logs)
	}

	// A new run starts: the latest failed run is still the previous run.
	h.moveTo(t, traceRunning)
	if a := decodeViewer(t, h.viewer("current", latest)); a.Source != "previous" || !strings.Contains(a.Logs, "TypeError") {
		t.Fatalf("running, selected run: %+v", a)
	}

	// Two more restarts: Kubernetes no longer lists the execution.
	h.moveTo(t, traceRestarted)
	reads := h.reads
	if w := h.viewer("current", latest); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "refresh the investigation") {
		t.Fatalf("rotated out, viewer: %d %s", w.Code, w.Body.String())
	}
	w = h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")
	if w.Code != http.StatusConflict || decodeViewer(t, w).Reason != "run_changed" || h.reads != reads {
		t.Fatalf("rotated out, analysis: %d %s reads=%d", w.Code, w.Body.String(), h.reads-reads)
	}

	// The pod is replaced under the same name: nothing bound to the old pod is read.
	replaced := traceLabPod(time.Now().UTC(), traceTerminated)
	replaced.UID = "uid-trace-replacement"
	_ = h.client.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), traceLabNS, traceLabName)
	if err := h.client.Tracker().Add(replaced); err != nil {
		t.Fatal(err)
	}
	if w := h.viewer("current", latest); w.Code != http.StatusConflict {
		t.Fatalf("replaced pod, viewer: %d %s", w.Code, w.Body.String())
	}
	w = h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "")
	if w.Code != http.StatusConflict || decodeViewer(t, w).Reason != "pod_replaced" || h.reads != reads {
		t.Fatalf("replaced pod, analysis: %d %s", w.Code, w.Body.String())
	}
}

// TestViewerReadIsBoundToItsExecution changes the pod while the log viewer
// reads it, between the status read the run was selected from and the
// kubelet's log read: the kubelet then serves another execution under the
// requested name, and the viewer must not return it as the requested run.
func TestViewerReadIsBoundToItsExecution(t *testing.T) {
	latest := executionToken(traceLabUID, traceLatestRun)
	replace := func(h *traceLabHarness) {
		replaced := traceLabPod(time.Now().UTC(), traceRunning)
		replaced.UID = "uid-trace-replacement"
		_ = h.client.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), traceLabNS, traceLabName)
		if err := h.client.Tracker().Add(replaced); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name            string
		from            traceLabState
		run, execution  string
		during          func(*traceLabHarness)
		wantLog, refuse string
	}{
		{name: "unchanged during the read", from: traceWaiting, run: "previous", execution: latest,
			wantLog: `TypeError: can only concatenate str (not "NoneType") to str`},
		{name: "previous run, two restarts during the read", from: traceWaiting, run: "previous", execution: latest,
			during: func(h *traceLabHarness) { h.moveTo(t, traceRestarted) }, refuse: "INFO starting trace"},
		{name: "current run, restart during the read", from: traceTerminated, run: "current", execution: latest,
			during: func(h *traceLabHarness) { h.moveTo(t, traceRunning) }, refuse: "INFO starting trace"},
		{name: "unbound current read, restart during the read", from: traceTerminated, run: "current",
			during: func(h *traceLabHarness) { h.moveTo(t, traceRunning) }, refuse: "INFO starting trace"},
		{name: "current run, runtime error for the run after it", from: traceTerminated, run: "current", execution: latest,
			during: func(h *traceLabHarness) { h.moveTo(t, traceRestarted) }, refuse: "unable to retrieve"},
		{name: "pod replaced during the read", from: traceWaiting, run: "previous", execution: latest,
			during: replace, refuse: "TypeError"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTraceLabHarness(t, tc.from, map[string]string{"opscart": "opscart"})
			read := h.srv.podLogReader
			h.srv.podLogReader = func(ctx context.Context, c kubernetes.Interface, ns, name string, o *corev1.PodLogOptions) ([]byte, error) {
				if tc.during != nil {
					tc.during(h)
				}
				return read(ctx, c, ns, name, o)
			}
			w := h.viewer(tc.run, tc.execution)
			a := decodeViewer(t, w)
			if tc.wantLog != "" {
				if w.Code != http.StatusOK || !strings.Contains(a.Logs, tc.wantLog) {
					t.Fatalf("%d %s", w.Code, w.Body.String())
				}
				return
			}
			if h.reads != 1 {
				t.Fatalf("the read was not made during the change: reads=%d", h.reads)
			}
			if w.Code != http.StatusConflict || a.Reason != "run_changed" || a.Logs != "" ||
				!strings.Contains(a.Error, "nothing was loaded") || strings.Contains(w.Body.String(), tc.refuse) ||
				strings.Contains(w.Body.String(), "docker://") || strings.Contains(w.Body.String(), "uid-trace") {
				t.Fatalf("another execution's log was returned or disclosed: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

// TestPreferredRun is the run the Evidence page offers first, for each
// state a container is reported in.
func TestPreferredRun(t *testing.T) {
	now := time.Now()
	ended := func(id string) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{ExitCode: 1, ContainerID: id, FinishedAt: metav1.NewTime(now)}
	}
	running := func(ready bool) corev1.ContainerState {
		return corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now)}}
	}
	for _, tc := range []struct {
		name   string
		status corev1.ContainerStatus
		want   string
		runs   string
	}{
		{"running with no previous run", corev1.ContainerStatus{ContainerID: "c://1", Ready: true, State: running(true)}, "current", "current"},
		{"running after a failed run", corev1.ContainerStatus{ContainerID: "c://2", Ready: true, RestartCount: 1, State: running(true),
			LastTerminationState: corev1.ContainerState{Terminated: ended("c://1")}}, "previous", "previous,current"},
		{"running and failing readiness after a restart", corev1.ContainerStatus{ContainerID: "c://2", RestartCount: 1, State: running(false),
			LastTerminationState: corev1.ContainerState{Terminated: ended("c://1")}}, "current", "previous,current"},
		{"terminated with an older lastState", corev1.ContainerStatus{ContainerID: "c://2", RestartCount: 1,
			State: corev1.ContainerState{Terminated: ended("c://2")}, LastTerminationState: corev1.ContainerState{Terminated: ended("c://1")}},
			"current", "previous,current"},
		{"waiting in CrashLoopBackOff", corev1.ContainerStatus{RestartCount: 3,
			State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			LastTerminationState: corev1.ContainerState{Terminated: ended("c://3")}}, "previous", "previous"},
		{"init container failing", corev1.ContainerStatus{RestartCount: 4,
			State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			LastTerminationState: corev1.ContainerState{Terminated: ended("c://s4")}}, "previous", "previous"},
		{"pending, never started", corev1.ContainerStatus{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var runs []string
			for _, r := range containerRuns("uid", &tc.status) {
				runs = append(runs, r.Run)
			}
			if got := preferredRun(&tc.status); got != tc.want || strings.Join(runs, ",") != tc.runs {
				t.Fatalf("preferred %q runs %v, want %q %s", got, runs, tc.want, tc.runs)
			}
		})
	}
}

// TestKubeletLogFailureIsNeverContent distinguishes the kubelet's error
// text, delivered as a successful response, from application output.
func TestKubeletLogFailureIsNeverContent(t *testing.T) {
	id := "docker://f51e577a1b2c" + strings.Repeat("0", 52)
	for _, tc := range []struct {
		name        string
		body        string
		timestamped bool
		failure     bool
	}{
		{"kubelet error", "unable to retrieve container logs for " + id, true, true},
		{"kubelet error with newline", "unable to retrieve container logs for " + id + "\n", true, true},
		{"containerd runtime", "unable to retrieve container logs for containerd://" + strings.Repeat("a", 64), true, true},
		{"an application line saying the same", stamped("unable to retrieve container logs for " + id), true, false},
		{"the same words among other lines", "unable to retrieve container logs for " + id + "\n" + stamped("INFO next"), true, false},
		{"an untimestamped read", "unable to retrieve container logs for " + id, false, false},
		{"other text", "unable to retrieve container logs for the operator", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := kubeletRetrievalFailure([]byte(tc.body), tc.timestamped)
			if ok != tc.failure || (ok && !strings.HasSuffix(strings.TrimSpace(tc.body), got)) {
				t.Fatalf("failure=%t id=%q", ok, got)
			}
		})
	}
	unavailable, attributed := kubeletLogUnavailable(&errKubeletLogUnavailable{ContainerID: id}, id)
	if !unavailable || !attributed {
		t.Fatal("the run's own kubelet error is not attributed to it")
	}
	if _, attributed := kubeletLogUnavailable(&errKubeletLogUnavailable{ContainerID: id}, "docker://other"); attributed {
		t.Fatal("a kubelet error naming another container was attributed to the read's run")
	}
	if logReadOutcome(&errKubeletLogUnavailable{ContainerID: id}, "docker://other") != "failed" {
		t.Fatal("an unattributed kubelet error is not a failed read")
	}
}

// TestTraceLabCredentialNeverLeaves follows the credential planted in the
// traceback through every OpsCart output except the authorized raw log
// viewer: page, analysis responses, server log and persisted incidents.
func TestTraceLabCredentialNeverLeaves(t *testing.T) {
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	var outputs []string
	outputs = append(outputs, h.page(t, store.IssueCrashLoop), h.page(t, store.IssueProbeFailure))
	for _, accept := range []string{"", "text/html"} {
		w := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, accept)
		if w.Code != http.StatusOK {
			t.Fatalf("analysis %d %s", w.Code, w.Body.String())
		}
		outputs = append(outputs, w.Body.String())
	}
	// The raw viewer is the authorized place for log content, as before.
	if !strings.Contains(decodeViewer(t, h.viewer("current", executionToken(traceLabUID, traceLatestRun))).Logs, traceCredential) {
		t.Fatal("the authorized raw log viewer no longer shows the log")
	}
	outputs = append(outputs, h.logged.String())
	for _, suffix := range []string{"", "-wal"} {
		if data, err := os.ReadFile(h.dbPath + suffix); err == nil {
			outputs = append(outputs, string(data))
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(h.dbPath), "*")); len(matches) == 0 {
		t.Fatal("no incident store")
	}
	for i, out := range outputs {
		if strings.Contains(out, traceCredential) || strings.Contains(out, "password=") {
			t.Fatalf("output %d carries the planted credential", i)
		}
	}
}

// TestInvestigationCommandsNameTheContext checks every command the
// investigation pages render, with a mapped context and without one.
func TestInvestigationCommandsNameTheContext(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contexts map[string]string
		want     string
	}{
		{"mapped", map[string]string{"opscart": "kind-opscart"}, " --context &#39;kind-opscart&#39;"},
		{"unmapped", map[string]string{}, " --context &lt;kubectl-context&gt;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTraceLabHarness(t, traceTerminated, tc.contexts)
			body := h.page(t, store.IssueCrashLoop)
			commands := 0
			for _, part := range strings.Split(body, `data-copy="`)[1:] {
				command := part[:strings.Index(part, `"`)]
				commands++
				if !strings.HasPrefix(command, "kubectl ") || !strings.HasSuffix(command, tc.want) {
					t.Errorf("command %q does not name the context", command)
				}
			}
			if commands < 2 {
				t.Fatalf("found %d commands", commands)
			}
			if tc.name == "unmapped" && !strings.Contains(body, "OpsCart cluster opscart is not mapped to a kubeconfig context.") {
				t.Error("the placeholder is not explained")
			}
			if strings.Contains(body, "--context &#39;opscart&#39;") && tc.name == "unmapped" {
				t.Error("the OpsCart cluster name was taken for a context")
			}
		})
	}
	// The retained and not-found views build their commands the same way.
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "kind-opscart"})
	_ = h.client.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), traceLabNS, traceLabName)
	body := h.page(t, store.IssueCrashLoop)
	for _, part := range strings.Split(body, `data-copy="`)[1:] {
		if command := part[:strings.Index(part, `"`)]; !strings.HasSuffix(command, " --context &#39;kind-opscart&#39;") {
			t.Errorf("not-found command %q does not name the context", command)
		}
	}
}

// TestTraceLabCredentialNeverReachesAI follows the planted credential into
// what OpsCart would send an AI provider, in both log transmission modes:
// the evidence it collects and the signals preview. No provider is called.
func TestTraceLabCredentialNeverReachesAI(t *testing.T) {
	now := time.Now().UTC()
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	// The signals preview is checked while the container waits to restart,
	// where trace-lab spends most of its time: the AI path does not determine
	// a target for the moment between two runs.
	for mode, state := range map[aianalysis.LogTransmission]traceLabState{aianalysis.LogTransmissionSignals: traceWaiting,
		aianalysis.LogTransmissionExcerpts: traceTerminated} {
		pod := traceLabPod(now, state)
		events := traceLabEvents(pod)
		audit := analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: events}, 7, now)
		scan := &clusterScan{report: &models.CloudCostReport{Timestamp: now, ClusterName: "opscart"}, wasteAudit: audit,
			aiPodEvidence: buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, now)}
		t.Run(string(mode), func(t *testing.T) {
			db := warRoomAITestStore{incidents: map[string][]store.IncidentSummary{"opscart": {{
				Fingerprint: store.WorkloadFingerprintForPod(traceLabNS, traceLabName, store.IssueCrashLoop), Namespace: traceLabNS, Resource: traceLabName,
				IssueType: store.IssueCrashLoop, Severity: "critical", Status: "active", FirstSeen: now.Add(-time.Hour), LastSeen: now}}}}
			srv := newWarRoomAITestServer([]string{"opscart"}, map[string]*clusterScan{"opscart": scan}, db, provider)
			srv.logsEnabled, srv.incidentEvidenceEnabled, srv.logTransmission = true, mode == aianalysis.LogTransmissionExcerpts, mode
			client := fake.NewSimpleClientset(pod.DeepCopy(), &events[0], &events[1])
			client.PrependReactor("list", "events", invEventsByField(client))
			srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
			reads := 0
			srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: traceLabTraceback()}, func(bool) { reads++ })
			selection := collectWarRoomAISelections(scan, "opscart", srv.db)[0]
			items, err := srv.collectInvestigationEvidenceFor(context.Background(), "opscart", scan, warRoomAICapture{Selection: selection},
				investigationFocus{Container: "trace"})
			if err != nil {
				t.Fatal(err)
			}
			evidence, _ := json.Marshal(items)
			if mode == aianalysis.LogTransmissionExcerpts && !strings.Contains(string(evidence), `TypeError: can only concatenate str`) {
				t.Fatalf("no excerpt was shared, so nothing was checked: %s", evidence)
			}
			outputs := []string{string(evidence)}
			if mode == aianalysis.LogTransmissionSignals {
				w := aiFormPost(t, srv.handleAILogSignalsPreview, "/api/investigation/ai/log-signals/preview?cluster=opscart",
					url.Values{"issue": {selection.Selector}}, "http://example.com")
				outputs = append(outputs, w.Body.String())
				if w.Code != http.StatusOK {
					t.Fatalf("preview %d %s", w.Code, w.Body.String())
				}
			}
			if reads == 0 {
				t.Fatal("the run's log was never read, so nothing was checked")
			}
			for i, out := range outputs {
				// An excerpt keeps the failing expression, with the value redacted.
				if strings.Contains(out, traceCredential) || strings.Count(out, "password=") != strings.Count(out, "password=[REDACTED]") {
					t.Fatalf("AI output %d carries the planted credential", i)
				}
			}
		})
	}
	if provider.callCount() != 0 {
		t.Fatalf("%d provider calls", provider.callCount())
	}
}
