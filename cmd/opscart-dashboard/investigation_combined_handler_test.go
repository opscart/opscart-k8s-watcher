package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// localHarness serves the local analysis endpoint over fake clusters. Every
// log read is counted by cluster and pod; reads return data or err, and
// during may change the cluster while a read is in flight.
type localHarness struct {
	srv     *server
	clients map[string]*fake.Clientset
	mu      sync.Mutex
	reads   []string // cluster/namespace/pod/container/previous
	data    []byte
	err     error
	during  func(kubernetes.Interface)
}

const logSentinel = "c2VjcmV0LXNob3VsZC1uZXZlci1sZWF2ZQ"

func newLocalHarness(t testing.TB, objects map[string][]runtime.Object, active map[string]*corev1.Pod) *localHarness {
	t.Helper()
	h := &localHarness{clients: map[string]*fake.Clientset{}}
	var clusters []string
	for cluster, objs := range objects {
		clusters = append(clusters, cluster)
		h.clients[cluster] = fake.NewSimpleClientset(objs...)
	}
	h.srv = newServer(clusters, store.NullStore{}, 0, false)
	h.srv.logsEnabled = true
	h.srv.analysisTimeout = 5 * time.Minute // classification is many times slower under the race detector
	h.srv.logTransmission = aianalysis.LogTransmissionOff
	h.srv.kubeClientFor = func(cluster string, _ *apiCounters) (kubernetes.Interface, error) {
		if c, ok := h.clients[cluster]; ok {
			return c, nil
		}
		return nil, errors.New("unknown cluster")
	}
	h.srv.podLogReader = func(_ context.Context, client kubernetes.Interface, ns, pod string, opts *corev1.PodLogOptions) ([]byte, error) {
		h.mu.Lock()
		for cluster, c := range h.clients {
			if kubernetes.Interface(c) == client {
				h.reads = append(h.reads, strings.Join([]string{cluster, ns, pod, opts.Container,
					map[bool]string{true: "previous", false: "current"}[opts.Previous]}, "/"))
			}
		}
		during, data, err := h.during, h.data, h.err
		h.mu.Unlock()
		if during != nil {
			during(client)
		}
		return data, err
	}
	for cluster, pod := range active {
		h.srv.getState(cluster).scan = activeCrashLoopScan(pod.Name, pod.Namespace)
	}
	return h
}

func (h *localHarness) readCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.reads)
}

// form is the selection the page would post for one run of pod.
func analysisForm(pod *corev1.Pod, workload, container, run, containerID string) url.Values {
	return url.Values{"type": {"crash_loop"}, "ns": {pod.Namespace}, "pod": {pod.Name}, "pod_uid": {string(pod.UID)},
		"workload": {workload}, "container": {container}, "run": {run}, "container_id": {containerID}}
}

func (h *localHarness) post(cluster string, form url.Values, edit func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, localAnalysisPath+"?cluster="+url.QueryEscape(cluster), strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://example.com")
	if edit != nil {
		edit(req)
	}
	w := httptest.NewRecorder()
	h.srv.handleLocalLogAnalysis(w, req)
	return w
}

func decodeView(t *testing.T, w *httptest.ResponseRecorder) localDiagnosisView {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	var v localDiagnosisView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// backoffPod is a standalone pod whose container trace waits in
// CrashLoopBackOff after a previous run that exited 1.
func backoffPod(name, uid string) *corev1.Pod {
	pod := fixturePod("lab", name, uid, nil, corev1.Container{Name: "trace", Image: "python:3.12-slim"})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("trace", "CrashLoopBackOff", 12,
		endedRun("Error", 1, 2*time.Minute, 110*time.Second, name+"-11"))}
	return pod
}

func tokenLog(extra ...string) []byte {
	return localLog(append([]string{"starting", tokenUnexplained + " client_secret=" + logSentinel}, extra...)...)
}

func singleCluster(t *testing.T, pod *corev1.Pod, objs ...runtime.Object) *localHarness {
	return newLocalHarness(t, map[string][]runtime.Object{"lab": append([]runtime.Object{pod}, objs...)},
		map[string]*corev1.Pod{"lab": pod})
}

func TestLocalAnalysisReadsOneSelectedRun(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	h := singleCluster(t, pod)
	h.data = tokenLog()
	v := decodeView(t, h.post("lab", analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil))
	if h.readCount() != 1 || h.reads[0] != "lab/lab/trace-1/trace/previous" {
		t.Fatalf("reads %v", h.reads)
	}
	if !v.Logs.Analyzed || v.Logs.Outcome != "lines" || v.Logs.Run != "previous" || v.Logs.ContainerID != "containerd://trace-1-11" {
		t.Fatalf("log status %+v", v.Logs)
	}
	// The application's own failure leads; how Kubernetes saw the run end
	// stays as supporting evidence.
	if v.Primary == nil || v.Primary.Code != "token_acquisition_rejected" || !viewHasFinding(&v, "container_exits_nonzero") || len(v.App) == 0 ||
		v.Decision == nil || v.Decision.Finding != v.Primary.ID || v.Decision.Action == nil {
		t.Fatalf("view %+v", v)
	}
	body := h.post("lab", analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil).Body.String()
	for _, leaked := range []string{logSentinel, "client_secret", "starting"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("response carries log content %q", leaked)
		}
	}
}

// The selection binds to the pod UID, workload, container and run, and a
// mismatch never falls back to another pod or run: nothing is read.
func TestLocalAnalysisRejectsStaleOrMismatchedTargets(t *testing.T) {
	waitingNew := backoffPod("trace-1", "uid-trace-1")
	running := fixturePod("lab", "web-1", "uid-web-1", nil, corev1.Container{Name: "app"})
	running.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", true, time.Hour, 0)}
	pending := fixturePod("lab", "pvc-1", "uid-pvc-1", nil, corev1.Container{Name: "app"})
	pending.Status.Phase = corev1.PodPending
	cases := []struct {
		name   string
		pod    *corev1.Pod
		form   url.Values
		status int
	}{
		{"replaced pod", waitingNew, analysisForm(waitingNew, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), http.StatusConflict},
		{"other workload", waitingNew, analysisForm(waitingNew, "Deployment/trace", "trace", "previous", "containerd://trace-1-11"), http.StatusConflict},
		{"unknown container", waitingNew, analysisForm(waitingNew, "Pod/trace-1", "sidecar", "previous", "containerd://trace-1-11"), http.StatusNotFound},
		{"run restarted since the page", waitingNew, analysisForm(waitingNew, "Pod/trace-1", "trace", "previous", "containerd://trace-1-10"), http.StatusConflict},
		{"current run while backing off", waitingNew, analysisForm(waitingNew, "Pod/trace-1", "trace", "current", "containerd://trace-1-12"), http.StatusConflict},
		{"no previous run", running, analysisForm(running, "Pod/web-1", "app", "previous", "containerd://app-now"), http.StatusConflict},
		{"never started", pending, analysisForm(pending, "Pod/pvc-1", "app", "current", "containerd://none"), http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := singleCluster(t, tc.pod)
			h.data = tokenLog()
			form := tc.form
			if tc.name == "replaced pod" {
				form.Set("pod_uid", "uid-trace-0")
			}
			w := h.post("lab", form, nil)
			if w.Code != tc.status || h.readCount() != 0 {
				t.Fatalf("status %d reads %d: %s", w.Code, h.readCount(), w.Body.String())
			}
			if strings.Contains(w.Body.String(), "trace-1-1") || strings.Contains(w.Body.String(), "uid-") {
				t.Fatalf("error echoes the request: %s", w.Body.String())
			}
		})
	}
}

func TestLocalAnalysisRequestGuards(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	good := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	extra := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	extra.Set("logs", "injected log content")
	missing := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	missing.Del("container_id")
	twice := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	twice.Add("pod", "other")
	badRun := analysisForm(pod, "Pod/trace-1", "trace", "both", "containerd://trace-1-11")
	cases := []struct {
		name    string
		cluster string
		form    url.Values
		edit    func(*http.Request)
		status  int
	}{
		{"get", "lab", good, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"cross origin", "lab", good, func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, http.StatusForbidden},
		{"cross site fetch", "lab", good, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusForbidden},
		{"json body", "lab", good, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusUnsupportedMediaType},
		{"unknown cluster", "other", good, nil, http.StatusBadRequest},
		{"browser-supplied log", "lab", extra, nil, http.StatusBadRequest},
		{"missing run identity", "lab", missing, nil, http.StatusBadRequest},
		{"repeated field", "lab", twice, nil, http.StatusBadRequest},
		{"invalid run", "lab", badRun, nil, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := singleCluster(t, pod)
			if w := h.post(tc.cluster, tc.form, tc.edit); w.Code != tc.status || h.readCount() != 0 {
				t.Fatalf("status %d reads %d: %s", w.Code, h.readCount(), w.Body.String())
			}
		})
	}
	t.Run("not under active investigation", func(t *testing.T) {
		h := singleCluster(t, pod)
		h.srv.getState("lab").scan = activeCrashLoopScan("other-1", "lab")
		if w := h.post("lab", good, nil); w.Code != http.StatusNotFound || h.readCount() != 0 {
			t.Fatalf("status %d reads %d", w.Code, h.readCount())
		}
	})
	t.Run("logs disabled", func(t *testing.T) {
		h := singleCluster(t, pod)
		h.srv.logsEnabled = false
		if w := h.post("lab", good, nil); w.Code != http.StatusNotFound || h.readCount() != 0 {
			t.Fatalf("status %d reads %d", w.Code, h.readCount())
		}
	})
	t.Run("concurrency bound", func(t *testing.T) {
		h := singleCluster(t, pod)
		for range maxLocalAnalyses {
			h.srv.localAnalyses.acquire() // whichever cluster they are for
		}
		if w := h.post("lab", good, nil); w.Code != http.StatusTooManyRequests || h.readCount() != 0 {
			t.Fatalf("status %d reads %d", w.Code, h.readCount())
		}
		h.srv.localAnalyses.release()
		if w := h.post("lab", good, nil); w.Code != http.StatusOK {
			t.Fatalf("a released slot was not reusable: %d", w.Code)
		}
		if n := h.srv.localAnalyses.active.Load(); n != maxLocalAnalyses-1 {
			t.Fatalf("%d slots held after a refusal and an analysis, want %d", n, maxLocalAnalyses-1)
		}
	})
	t.Run("registered behind authentication", func(t *testing.T) {
		h := singleCluster(t, pod)
		h.srv.auth = &authConfig{username: "operator", password: "test-password", source: authSourceEnv}
		req := httptest.NewRequest(http.MethodPost, localAnalysisPath+"?cluster=lab", strings.NewReader(good.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://example.com")
		w := httptest.NewRecorder()
		h.srv.newMux().ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || h.readCount() != 0 {
			t.Fatalf("unauthenticated status %d reads %d", w.Code, h.readCount())
		}
	})
}

// A read that fails, finds nothing or is cut short is a limitation of the
// result, never a failed analysis or a fabricated diagnosis.
func TestLocalAnalysisReadOutcomes(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	forbidden := apierrors.NewForbidden(schema.GroupResource{Resource: "pods/log"}, "trace-1", errors.New("rbac"))
	cases := []struct {
		name     string
		data     []byte
		err      error
		during   func(kubernetes.Interface)
		outcome  string
		analyzed bool
		limit    string
	}{
		{"denied", nil, forbidden, nil, "denied", false, "log_read_denied"},
		{"timeout", nil, context.DeadlineExceeded, nil, "timeout", false, "log_read_timeout"},
		{"not retained", nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "trace-1"), nil, "unavailable", false, "log_unavailable"},
		{"failed", nil, errors.New("stream reset"), nil, "failed", false, "read_failed"},
		{"empty", []byte{}, nil, nil, "empty", true, "unsupported_evidence"},
		{"traceback", localLog(pythonTrace...), nil, nil, "lines", true, "cause_not_verified"},
		{"unknown format", localLog("starting worker", "the error budget is fine"), nil, nil, "lines", true, "unsupported_evidence"},
		{"truncated", append(tokenLog(), make([]byte, investigationLogMaxBytes)...), nil, nil, "lines", true, "log_coverage_partial"},
		{"restarted during the read", tokenLog(), nil, restartDuringRead(pod), "unattributed", false, "run_not_confirmed"},
		{"replaced during the read", tokenLog(), nil, replaceDuringRead(pod), "unattributed", false, "run_not_confirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := singleCluster(t, pod.DeepCopy())
			h.data, h.err, h.during = tc.data, tc.err, tc.during
			v := decodeView(t, h.post("lab", form, nil))
			reads := 1
			if len(tc.data) > int(logStartMaxBytes) {
				reads = 2 // the start reached its limit, so the tail was read too
			}
			if v.Logs.Outcome != tc.outcome || v.Logs.Analyzed != tc.analyzed || h.readCount() != reads {
				t.Fatalf("log status %+v reads %d", v.Logs, h.readCount())
			}
			if !strings.Contains(limitList(v.Limits), tc.limit) {
				t.Fatalf("limitations %s, want %s", limitList(v.Limits), tc.limit)
			}
			if v.Primary == nil || !viewHasFinding(&v, "container_exits_nonzero") || v.Outcome != "diagnosis_partial" ||
				(!tc.analyzed && v.Primary.Code != "container_exits_nonzero") {
				t.Fatalf("the Kubernetes diagnosis was lost: %+v", v.Primary)
			}
			if !tc.analyzed && len(v.App) > 0 {
				t.Fatalf("unexamined content became evidence: %+v", v.App)
			}
		})
	}
}

func restartDuringRead(pod *corev1.Pod) func(kubernetes.Interface) {
	return func(c kubernetes.Interface) {
		p, _ := c.CoreV1().Pods(pod.Namespace).Get(context.Background(), pod.Name, metav1.GetOptions{})
		p.Status.ContainerStatuses[0].RestartCount++
		p.Status.ContainerStatuses[0].LastTerminationState.Terminated.ContainerID = "containerd://trace-1-12"
		_, _ = c.CoreV1().Pods(pod.Namespace).UpdateStatus(context.Background(), p, metav1.UpdateOptions{})
	}
}

func replaceDuringRead(pod *corev1.Pod) func(kubernetes.Interface) {
	return func(c kubernetes.Interface) {
		_ = c.CoreV1().Pods(pod.Namespace).Delete(context.Background(), pod.Name, metav1.DeleteOptions{})
		p := pod.DeepCopy()
		p.UID, p.ResourceVersion = "uid-trace-2", ""
		_, _ = c.CoreV1().Pods(pod.Namespace).Create(context.Background(), p, metav1.CreateOptions{})
	}
}

// Local results do not depend on AI configuration or outbound policy, and
// no provider is called, even one that would fail.
func TestLocalAnalysisIndependentOfAI(t *testing.T) {
	pod := fixturePod("lab", "api-1", "uid-api-1", nil, corev1.Container{Name: "app", ReadinessProbe: httpProbe("/ready", intstr.FromInt32(8080), 3)})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", false, time.Hour, 0)}
	ready := podEventFor(pod, "ev-ready", "Warning", "Unhealthy", "kubelet", "spec.containers{app}",
		"Readiness probe failed: HTTP probe failed with statuscode: 503", 12, time.Minute)
	ready.Name = "ev-ready"
	cases := []struct {
		name     string
		provider aianalysis.AIProvider
		incident bool
		policy   aianalysis.LogTransmission
	}{
		{"ai disabled", nil, false, aianalysis.LogTransmissionOff},
		{"ai enabled, sharing off", &localProviderCounter{}, true, aianalysis.LogTransmissionOff},
		{"ai enabled, signals", &localProviderCounter{}, true, aianalysis.LogTransmissionSignals},
		{"ai enabled, excerpts", &localProviderCounter{}, true, aianalysis.LogTransmissionExcerpts},
		{"provider failing", &fakeWarRoomAIProvider{err: errors.New("provider down")}, true, aianalysis.LogTransmissionExcerpts},
	}
	var first string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := singleCluster(t, pod, &ready)
			h.data = tokenLog()
			h.srv.aiProvider, h.srv.incidentEvidenceEnabled, h.srv.logTransmission = tc.provider, tc.incident, tc.policy
			w := h.post("lab", analysisForm(pod, "Pod/api-1", "app", "current", "containerd://app-now"), nil)
			v := decodeView(t, w)
			if v.Primary == nil || len(v.Relations) == 0 {
				t.Fatalf("view %+v", v)
			}
			if first == "" {
				first = w.Body.String()
			} else if w.Body.String() != first {
				t.Fatalf("the local result depends on AI configuration:\n%s\n%s", first, w.Body.String())
			}
			switch p := tc.provider.(type) {
			case *localProviderCounter:
				if p.calls != 0 {
					t.Fatalf("provider called %d times", p.calls)
				}
			case *fakeWarRoomAIProvider:
				if p.callCount() != 0 {
					t.Fatalf("provider called %d times", p.callCount())
				}
			}
		})
	}
}

// Only the selected replica is read, and nothing about another replica is
// implied; ownership is verified through the ReplicaSet.
func TestLocalAnalysisSelectedReplicaOnly(t *testing.T) {
	deploy := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "lab", Name: "api", UID: "uid-deploy-api"}}
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "lab", Name: "api-7c9d8", UID: "uid-rs-api",
		OwnerReferences: []metav1.OwnerReference{controllerRef("Deployment", deploy.Name, deploy.UID)}}}
	var replicas []runtime.Object
	for _, name := range []string{"api-7c9d8-aaaaa", "api-7c9d8-bbbbb"} {
		p := fixturePod("lab", name, "uid-"+name, nil, corev1.Container{Name: "app"})
		p.OwnerReferences = []metav1.OwnerReference{controllerRef("ReplicaSet", rs.Name, rs.UID)}
		p.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", false, time.Hour, 0)}
		replicas = append(replicas, p)
	}
	selected := replicas[1].(*corev1.Pod)
	h := newLocalHarness(t, map[string][]runtime.Object{"lab": append(replicas, rs, deploy)}, map[string]*corev1.Pod{"lab": selected})
	h.data = tokenLog()
	v := decodeView(t, h.post("lab", analysisForm(selected, "Deployment/api", "app", "current", "containerd://app-now"), nil))
	if h.readCount() != 1 || h.reads[0] != "lab/lab/api-7c9d8-bbbbb/app/current" {
		t.Fatalf("reads %v", h.reads)
	}
	if v.Pod.UID != string(selected.UID) || v.Workload.Kind != "Deployment" || v.Workload.UID != "uid-deploy-api" {
		t.Fatalf("identity %+v %+v", v.Pod, v.Workload)
	}
	if strings.Contains(viewJSON(v), "aaaaa") {
		t.Fatal("the result mentions another replica")
	}
	// Without its ReplicaSet only the verified link is the workload.
	h = newLocalHarness(t, map[string][]runtime.Object{"lab": {selected}}, map[string]*corev1.Pod{"lab": selected})
	h.data = tokenLog()
	v = decodeView(t, h.post("lab", analysisForm(selected, "ReplicaSet/api-7c9d8", "app", "current", "containerd://app-now"), nil))
	if v.Workload.Kind != "ReplicaSet" || v.Workload.UID != "uid-rs-api" {
		t.Fatalf("partial ownership: %+v", v.Workload)
	}
	// Conflicting controllers leave ownership unverified: the workload is
	// unknown, never taken from the pod's name.
	ambiguous := selected.DeepCopy()
	ambiguous.OwnerReferences = append(ambiguous.OwnerReferences, controllerRef("ReplicaSet", "api-other", "uid-rs-other"))
	h = newLocalHarness(t, map[string][]runtime.Object{"lab": {ambiguous}}, map[string]*corev1.Pod{"lab": ambiguous})
	h.data = tokenLog()
	label, _ := investigationIdentityLabels(newOwnerResolver(h.clients["lab"], nil).identify(ambiguous), ambiguous.Name)
	v = decodeView(t, h.post("lab", analysisForm(ambiguous, label, "app", "current", "containerd://app-now"), nil))
	if v.Workload.Kind != "" || v.Workload.Name != "" || v.Workload.Label != "Pod/"+ambiguous.Name {
		t.Fatalf("unverified ownership became a workload: %+v", v.Workload)
	}
}

func controllerRef(kind, name string, uid types.UID) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{Kind: kind, Name: name, UID: uid, Controller: &yes,
		APIVersion: map[string]string{"Deployment": "apps/v1", "ReplicaSet": "apps/v1"}[kind]}
}

func viewJSON(v localDiagnosisView) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Two clusters hold a pod with the same namespace and name: each analysis
// reads and reports only its own cluster's pod.
func TestLocalAnalysisClusterIsolation(t *testing.T) {
	a, b := backoffPod("trace-1", "uid-a"), backoffPod("trace-1", "uid-b")
	h := newLocalHarness(t, map[string][]runtime.Object{"east": {a}, "west": {b}},
		map[string]*corev1.Pod{"east": a, "west": b})
	h.data = tokenLog()
	v := decodeView(t, h.post("west", analysisForm(b, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil))
	if v.Cluster != "west" || v.Pod.UID != "uid-b" || h.reads[0] != "west/lab/trace-1/trace/previous" {
		t.Fatalf("cluster %s pod %s reads %v", v.Cluster, v.Pod.UID, h.reads)
	}
	if w := h.post("east", analysisForm(b, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil); w.Code != http.StatusConflict || h.readCount() != 1 {
		t.Fatalf("another cluster's pod UID was accepted: %d", w.Code)
	}
}

// The Evidence page builds the Kubernetes-only diagnosis from what it
// already read: no log read and no provider call, whatever the AI settings.
func TestEvidencePageReadsNoLogs(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	for _, logs := range []bool{true, false} {
		h := singleCluster(t, pod)
		h.srv.logsEnabled = logs
		h.data = tokenLog()
		counter := &localProviderCounter{}
		h.srv.aiProvider = counter
		req := httptest.NewRequest(http.MethodGet, "/investigate?cluster=lab&ns=lab&pod=trace-1&type=crash_loop", nil)
		rec := httptest.NewRecorder()
		h.srv.handleInvestigationPage(rec, req)
		if rec.Code != http.StatusOK || h.readCount() != 0 || counter.calls != 0 {
			t.Fatalf("logs=%v status %d reads %d provider calls %d", logs, rec.Code, h.readCount(), counter.calls)
		}
		events, err := listPodEvents(context.Background(), h.clients["lab"], "lab", "trace-1", "uid-trace-1")
		v := h.srv.pageLocalDiagnosis("lab", pod, newOwnerResolver(h.clients["lab"], nil).identify(pod), events, err, time.Now().UTC())
		wantAccess := map[bool]string{true: "not_requested", false: "disabled"}[logs]
		if v.Logs.Access != wantAccess || v.Logs.Analyzed || v.Primary == nil {
			t.Fatalf("logs=%v view %+v", logs, v.Logs)
		}
		if !logs && !strings.Contains(limitList(v.Limits), "logs_disabled") {
			t.Fatalf("disabled logs are not a limitation: %s", limitList(v.Limits))
		}
		if h.readCount() != 0 {
			t.Fatal("the page diagnosis read a log")
		}
	}
}

// An explicit AI generation for the same pod neither changes nor replaces
// the local result, and the local analysis never calls the provider.
func TestLocalAnalysisUnaffectedByAIGeneration(t *testing.T) {
	scan, db := warRoomAICrashFixture("prod", 7)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, provider)
	pod := fixturePod("payments", "payments-0", "uid-payments-0", nil, corev1.Container{Name: "app"})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "CrashLoopBackOff", 7,
		endedRun("Error", 1, 2*time.Minute, 110*time.Second, "app-6"))}
	client := fake.NewSimpleClientset(pod)
	srv.logsEnabled = true
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
	srv.podLogReader = func(context.Context, kubernetes.Interface, string, string, *corev1.PodLogOptions) ([]byte, error) {
		return tokenLog(), nil
	}
	handler := srv.newMux()
	local := func() string {
		form := analysisForm(pod, "Pod/payments-0", "app", "previous", "containerd://app-6")
		req := httptest.NewRequest(http.MethodPost, localAnalysisPath+"?cluster=prod", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://example.com")
		req.SetBasicAuth("operator", "test-password")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("local analysis %d: %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	before := local()
	if provider.callCount() != 0 {
		t.Fatal("the local analysis called the provider")
	}
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	if ai := warRoomAIPost(t, handler, "/api/warroom/ai-analysis?cluster=prod", selector, "http://example.com", true); ai.Code != http.StatusOK {
		t.Fatalf("AI generation %d: %s", ai.Code, ai.Body.String())
	}
	if after := local(); after != before || provider.callCount() != 1 {
		t.Fatalf("calls %d; local result changed after AI generation:\n%s\n%s", provider.callCount(), before, after)
	}
}

// viewHasFinding reports whether the primary or a supporting finding has
// code.
func viewHasFinding(v *localDiagnosisView, code string) bool {
	if v.Primary != nil && v.Primary.Code == code {
		return true
	}
	for _, f := range v.Others {
		if f.Code == code {
			return true
		}
	}
	return false
}

// Output that nothing interprets is shown as output, not as a finding, a
// reason or a cause; it is masked and exists only in that response.
func TestLastOutputPanel(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	h := singleCluster(t, pod)
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	panel := func() string {
		return panelText(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
	}
	const label = "Last application output — not interpreted"
	h.data = localLog("loading glazes", "opened ledger <b>4</b>, vault_password="+logSentinel)
	text := panel()
	if !strings.Contains(text, label) || !strings.Contains(text, "opened ledger <b>4</b>") {
		t.Fatalf("no output block: %s", text)
	}
	for _, banned := range []string{logSentinel, "Reason reported by the application", "The application reports"} {
		if strings.Contains(text, banned) {
			t.Errorf("panel shows %q: %s", banned, text)
		}
	}
	h.data = localLog("loading glazes", "ERROR cannot read glaze ledger 4")
	if text = panel(); strings.Contains(text, label) || !strings.Contains(text, "cannot read glaze ledger 4") {
		t.Errorf("a reported failure is shown as output: %s", text)
	}
	v := decodeView(t, h.post("lab", form, nil))
	if v.Logs.Outcome != "lines" || len(v.App) == 0 {
		t.Errorf("view %+v", v)
	}
	if reads := h.readCount(); reads != 3 {
		t.Errorf("%d log reads for 3 requests", reads)
	}
}
