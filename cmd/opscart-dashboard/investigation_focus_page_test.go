package main

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// The production-shaped multi-container OOM incident: a healthy service-mesh
// proxy first in the specification, and the application running again after
// its previous run was OOMKilled. Names are synthetic.

const (
	meshNS  = "orders"
	meshPOD = "order-engine-v2-59df9bdc78-abcde"
)

func meshOOMPod(failing, healthy string) *corev1.Pod {
	memory := resource.MustParse("4Gi")
	limits := corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: memory},
		Limits: corev1.ResourceList{corev1.ResourceMemory: memory}}
	ended := metav1.NewTime(time.Now().Add(-3 * time.Minute).UTC().Truncate(time.Second))
	containers := map[string]corev1.Container{
		"istio-proxy":     {Name: "istio-proxy", Image: "registry.example/proxyv2:1"},
		"order-engine-v2": {Name: "order-engine-v2", Image: "registry.example/order-engine:2", Resources: limits},
	}
	run := func(name string, restarts int32) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: name, Ready: true, RestartCount: restarts, ContainerID: "containerd://" + name + "-now",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(ended.Add(time.Minute))}}}
	}
	oom := run(failing, 3)
	oom.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137,
		StartedAt: metav1.NewTime(ended.Add(-time.Hour)), FinishedAt: ended, ContainerID: "containerd://" + failing + "-prev"}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: meshNS, Name: meshPOD, UID: types.UID("uid-" + meshPOD), CreationTimestamp: metav1.Now()},
		Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyAlways,
			Containers: []corev1.Container{containers["istio-proxy"], containers["order-engine-v2"]}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{run(healthy, 0), oom}},
	}
}

func meshOOMServer(t *testing.T, pod *corev1.Pod) (*server, *fake.Clientset) {
	t.Helper()
	srv := newTestServer()
	srv.logsEnabled = true
	srv.kubectlContexts = map[string]string{bogusClusterCtx: "aks-lab"}
	client := fake.NewSimpleClientset(pod)
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
	srv.getState(bogusClusterCtx).scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{
		{Name: meshPOD, Namespace: meshNS, Kind: analyzer.StalePodZombie, Status: "OOMKilled", RestartCount: 3}}}}
	return srv, client
}

func meshPage(t *testing.T, srv *server) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/investigate?cluster="+bogusClusterCtx+"&ns="+meshNS+"&pod="+meshPOD+"&type=oomkilled", nil)
	rec := httptest.NewRecorder()
	srv.handleInvestigationPage(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	return html.UnescapeString(rec.Body.String())
}

var (
	tagPattern   = regexp.MustCompile(`<[^>]+>`)
	spacePattern = regexp.MustCompile(`\s+`)
)

func meshText(body string) string {
	return strings.TrimSpace(spacePattern.ReplaceAllString(tagPattern.ReplaceAllString(body, " "), " "))
}

// Every section of the page describes the container the OOM kill happened
// in, whichever position it has in the pod, and the operator can still read
// the healthy proxy's logs.
func TestMultiContainerOOMInvestigationFocus(t *testing.T) {
	for _, tc := range []struct{ name, failing, healthy string }{
		{"application OOMKilled behind a healthy proxy", "order-engine-v2", "istio-proxy"},
		{"proxy OOMKilled beside a healthy application", "istio-proxy", "order-engine-v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, client := meshOOMServer(t, meshOOMPod(tc.failing, tc.healthy))
			body := meshPage(t, srv)
			text := meshText(body)
			for _, want := range []string{
				`<span title="Focus container">` + tc.failing + `</span>`,
				`<option value="` + tc.failing + `" `,
				"kubectl describe pod '" + meshPOD + "' -n '" + meshNS + "' --context 'aks-lab'",
				"View previous container logs",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("page lacks %s", want)
				}
			}
			observation := text[strings.Index(text, "Current observation"):]
			observation = observation[:strings.Index(observation, "Pod age")]
			for _, want := range []string{"Container " + tc.failing, "Restarts 3", "Last termination OOMKilled · exit code 137"} {
				if !strings.Contains(observation, want) {
					t.Errorf("Current observation lacks %q: %s", want, observation)
				}
			}
			if !regexp.MustCompile(`<option value="` + regexp.QuoteMeta(tc.failing) + `"[^>]*data-default="previous"[^>]* selected>`).MatchString(body) {
				t.Error("the failing container's previous run is not the default log selection")
			}
			if strings.Contains(text, "OOMKilled termination for "+tc.healthy) || strings.Contains(text, "Container "+tc.healthy+" Container state") {
				t.Errorf("the page describes the healthy %s as the incident container", tc.healthy)
			}
			if tc.failing == "order-engine-v2" && !strings.Contains(text, "Configured on order-engine-v2") {
				t.Error("resources are not the application's")
			}
			for _, command := range regexp.MustCompile(`kubectl [^<"]*`).FindAllString(body, -1) {
				if strings.Contains(command, "-c '"+tc.healthy+"'") || !strings.Contains(command, "--context 'aks-lab'") {
					t.Errorf("command %q", command)
				}
			}
			if strings.Contains(body, "data-focus-note") {
				t.Error("an established focus is described as unattributed")
			}
			// The page reads the pod, its events and the blast radius only;
			// choosing the focus adds no read.
			counts := map[string]int{}
			for _, a := range client.Actions() {
				counts[a.GetVerb()+" "+a.GetResource().Resource]++
			}
			if counts["list events"] != 1 || counts["get pods"] != 1 {
				t.Errorf("Kubernetes reads %v", counts)
			}

			// 17: the operator can still read the healthy container's logs;
			// the read is exactly the one chosen.
			srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
				if o.Container != tc.healthy || o.Previous {
					t.Fatalf("read %s previous=%v", o.Container, o.Previous)
				}
				return []byte("2026-12-22T10:00:00Z " + tc.healthy + " ready\n"), nil
			}
			req := httptest.NewRequest(http.MethodGet, "/api/investigation/logs?cluster="+bogusClusterCtx+"&ns="+meshNS+"&pod="+meshPOD+
				"&type=oomkilled&container="+tc.healthy+"&previous=false", nil)
			rec := httptest.NewRecorder()
			srv.handleInvestigationLogs(rec, req)
			var payload struct{ Container, Logs string }
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || rec.Code != http.StatusOK ||
				payload.Container != tc.healthy || !strings.Contains(payload.Logs, tc.healthy+" ready") {
				t.Fatalf("explicit log selection %d %+v %v", rec.Code, payload, err)
			}
		})
	}
}

// 19-20: analysis of the application's previous run keeps DI-03C execution
// identity on a multi-container pod: a replaced pod, a run that restarted
// since the page, or a restart during the read is refused or reported as
// unattributed, and nothing falls back to the healthy proxy's logs.
func TestMultiContainerAnalysisKeepsExecutionIdentity(t *testing.T) {
	pod := meshOOMPod("order-engine-v2", "istio-proxy")
	form := analysisForm(pod, "Pod/"+meshPOD, "order-engine-v2", "previous", "containerd://order-engine-v2-prev")
	form.Set("type", "oomkilled")
	restart := func(c kubernetes.Interface) {
		p, _ := c.CoreV1().Pods(meshNS).Get(context.Background(), meshPOD, metav1.GetOptions{})
		for i := range p.Status.ContainerStatuses {
			if s := &p.Status.ContainerStatuses[i]; s.Name == "order-engine-v2" {
				s.RestartCount++
				s.LastTerminationState.Terminated.ContainerID = "containerd://order-engine-v2-later"
			}
		}
		_, _ = c.CoreV1().Pods(meshNS).UpdateStatus(context.Background(), p, metav1.UpdateOptions{})
	}
	for _, tc := range []struct {
		name    string
		edit    func(url.Values)
		during  func(kubernetes.Interface)
		status  int
		reads   int
		outcome string
	}{
		{name: "selected run", status: http.StatusOK, reads: 1, outcome: "lines"},
		{name: "replaced pod", edit: func(f url.Values) { f.Set("pod_uid", "uid-earlier") }, status: http.StatusConflict},
		{name: "restarted since the page", edit: func(f url.Values) { f.Set("container_id", "containerd://order-engine-v2-older") },
			status: http.StatusConflict},
		{name: "restarted during the read", during: restart, status: http.StatusOK, reads: 1, outcome: "unattributed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newLocalHarness(t, map[string][]runtime.Object{"lab": {pod.DeepCopy()}}, nil)
			h.srv.getState("lab").scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{
				{Name: meshPOD, Namespace: meshNS, Kind: analyzer.StalePodZombie, Status: "OOMKilled", RestartCount: 3}}}}
			h.data, h.during = localLog("INFO order-engine-v2 warming order cache"), tc.during
			f := url.Values{}
			for k, v := range form {
				f[k] = append([]string(nil), v...)
			}
			if tc.edit != nil {
				tc.edit(f)
			}
			w := h.post("lab", f, nil)
			if w.Code != tc.status || h.readCount() != tc.reads {
				t.Fatalf("status %d reads %v: %s", w.Code, h.reads, w.Body.String())
			}
			for _, r := range h.reads {
				if r != "lab/"+meshNS+"/"+meshPOD+"/order-engine-v2/previous" {
					t.Fatalf("read %s", r)
				}
			}
			if tc.outcome != "" {
				if v := decodeView(t, w); v.Logs.Outcome != tc.outcome || v.Logs.Container != "order-engine-v2" {
					t.Fatalf("log status %+v", v.Logs)
				}
			}
		})
	}
}
