package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// The OpsCart Intelligence browser fixture serves the seven acceptance
// workloads of combinedScenarios, the enterprise Java startup failure and a
// worker crashing with an unfamiliar exception, on two clusters, with their logs, under
// several dashboard configurations. Every Kubernetes action, log read and
// provider call is counted so the browser checks can assert them. All names
// and log lines are synthetic.

// intelPod is one served pod: the scenario's state, the issue type it is
// listed under, and its logs by container and run.
type intelPod struct {
	cluster, issue string
	pod            *corev1.Pod
	events         []corev1.Event
	logs           map[string][]byte // container/run
	byID           map[string][]byte // or by container ID, served as the kubelet serves them
	owner          string            // Deployment name, when controlled
	classified     bool              // the scan lists it as the real classifier does
}

// intelHostileReason and intelHostileLog put markup in what Kubernetes
// reports and in what the application logs.
const intelHostileReason = `"><img src=x onerror="window.__intel=3">`

const intelHostileLog = "ERROR operation=load_catalog direction=outbound dependency=<img/src=x/onerror=window.__intel=1> method=GET route=/<svg/onload=window.__intel=2> status=404"

func intelPods() []intelPod {
	shift := time.Since(kubeNow).Truncate(time.Second)
	var out []intelPod
	scenarios := append(combinedScenarios(), relayScenario("com.microsoft.azure.servicebus.primitives.MessagingEntityNotFoundException",
		"The messaging entity "+relayEntity+" could not be found."), unseenWorkerScenario())
	for _, s := range scenarios {
		p := intelPod{cluster: s.subject.Cluster, pod: s.pod.DeepCopy(), events: s.events, logs: map[string][]byte{}, issue: "crash_loop"}
		if s.name == traceLabName {
			// The live trace-lab report: observed between two runs, its older
			// run already removed by the runtime.
			p.pod, p.logs, p.byID, p.classified = traceLabPod(kubeNow, traceTerminated), map[string][]byte{}, map[string][]byte{traceLatestRun: traceLabTraceback()}, true
			p.events = traceLabEvents(p.pod)
			p.issue = classifiedIssue(p.pod, p.events)
		}
		if s.read != nil {
			p.logs[s.read.container+"/"+runName(s.read.recency)] = s.read.data
		}
		switch s.name {
		case "java-identity", "java-downstream-404", "checkout-api":
			p.owner = s.subject.WorkloadName
			if s.name != "checkout-api" {
				p.issue = "probe_failure"
			}
		case "missing-pvc-lab", "init-identity-lab":
			p.issue = "pod_startup_blocked"
		}
		out = append(out, p)
	}
	// A pod of the same name on the other cluster, in another state: its
	// evidence must stay on its own cluster's page.
	twin := intelTwin(out)
	// Hostile application labels, and a container with two readable runs.
	hostile := fixturePod("opscart-ai-lab", "hostile-lab", "uid-hostile", nil, corev1.Container{Name: "app", Image: "busybox:1.36"})
	hostile.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "CrashLoopBackOff", 3,
		endedRun(intelHostileReason, 1, 2*time.Minute, 100*time.Second, "hostile-2"))}
	multi := fixturePod("opscart-ai-lab", "multi-run-lab", "uid-multi", nil, corev1.Container{Name: "app", Image: "busybox:1.36"})
	running := kubeRunningStatus("app", false, 5*time.Minute, 2)
	running.LastTerminationState.Terminated = endedRun("Error", 1, 7*time.Minute, 6*time.Minute, "multi-1")
	multi.Status.ContainerStatuses = []corev1.ContainerStatus{running}
	out = append(out, twin, intelMeshPod("order-engine-v2-59df9bdc78-abcde", "order-engine-v2", "istio-proxy"),
		intelMeshPod("order-gateway-7c4d9f8b6-fghij", "istio-proxy", "order-engine-v2"),
		intelPod{cluster: "opscart", issue: "crash_loop", pod: hostile, logs: map[string][]byte{"app/previous": localLog("starting", intelHostileLog)}},
		intelPod{cluster: "opscart", issue: "crash_loop", pod: multi, logs: map[string][]byte{
			"app/previous": localLog("starting", routeRejected), "app/current": localLog("INFO serving")}})
	for i := range out {
		p := &out[i]
		p.pod.CreationTimestamp = metav1.NewTime(kubeNow.Add(-time.Hour).Add(shift))
		shiftStatuses(p.pod.Status.InitContainerStatuses, shift)
		shiftStatuses(p.pod.Status.ContainerStatuses, shift)
		for j := range p.events {
			e := &p.events[j]
			e.Name = string(e.UID)
			e.FirstTimestamp, e.LastTimestamp = metav1.NewTime(e.FirstTimestamp.Add(shift)), metav1.NewTime(e.LastTimestamp.Add(shift))
		}
		if p.owner != "" {
			controller := true
			rs := p.pod.Name[:strings.LastIndex(p.pod.Name, "-")]
			p.pod.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rs,
				UID: types.UID(p.pod.Namespace + "/" + rs), Controller: &controller}}
		}
	}
	return out
}

// intelMeshPod is the production-shaped multi-container OOM incident: a
// service-mesh proxy first in the specification, the application with a 4Gi
// memory limit, both running, and failing's previous run OOMKilled after
// three restarts; well stays healthy. Each container has its own readable logs.
func intelMeshPod(name, failing, well string) intelPod {
	memory := resource.MustParse("4Gi")
	app := corev1.Container{Name: "order-engine-v2", Image: "registry.example/order-engine:2", Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceMemory: memory}, Limits: corev1.ResourceList{corev1.ResourceMemory: memory}}}
	pod := fixturePod("orders", name, "uid-"+name, nil, corev1.Container{Name: "istio-proxy", Image: "registry.example/proxyv2:1"}, app)
	pod.Status.Phase = corev1.PodRunning
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{healthy(well), recovered(failing, 3, "OOMKilled", 137)}
	return intelPod{cluster: "opscart", issue: "oomkilled", pod: pod, logs: map[string][]byte{
		failing + "/previous": localLog("INFO "+failing+" warming order cache", "INFO "+failing+" cache entries 1840000"),
		failing + "/current":  localLog("INFO " + failing + " started after restart"),
		well + "/current":     localLog("INFO " + well + " ready"),
	}}
}

// classifiedIssue is the War Room issue type the dashboard's classifier
// gives the pod and its events.
func classifiedIssue(pod *corev1.Pod, events []corev1.Event) string {
	audit := analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: events}, 7, kubeNow)
	if len(audit.StalePods) != 1 {
		panic("the classifier found no single finding for " + pod.Name)
	}
	return zombieTypeForStatus(audit.StalePods[0].Status)
}

func intelTwin(pods []intelPod) intelPod {
	for _, p := range pods {
		if p.pod.Name == "trace-lab-1796224596" {
			twin := intelPod{cluster: "minikube", issue: "crash_loop", pod: p.pod.DeepCopy(),
				logs: map[string][]byte{"trace/previous": localLog("INFO minikube twin")}}
			twin.pod.UID = "uid-trace-minikube"
			twin.pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("trace", "CrashLoopBackOff", 7,
				endedRun("Error", 3, 3*time.Minute, 170*time.Second, "trace-twin-6"))}
			return twin
		}
	}
	panic("trace scenario missing")
}

// shiftStatuses moves fixture times to the present, keeping their spacing.
func shiftStatuses(statuses []corev1.ContainerStatus, d time.Duration) {
	move := func(t *metav1.Time) {
		if !t.IsZero() {
			*t = metav1.NewTime(t.Add(d))
		}
	}
	for i := range statuses {
		s := &statuses[i]
		if r := s.State.Running; r != nil {
			move(&r.StartedAt)
		}
		for _, t := range []*corev1.ContainerStateTerminated{s.State.Terminated, s.LastTerminationState.Terminated} {
			if t != nil {
				move(&t.StartedAt)
				move(&t.FinishedAt)
			}
		}
	}
}

// intelServer is one dashboard configuration and what it was asked to do.
type intelServer struct {
	Name string `json:"name"`
	URL  string `json:"url"`

	srv     *server
	pods    []intelPod
	clients map[string]*fake.Clientset
	mu      sync.Mutex
	reads   map[string]int // cluster: log reads
	mode    atomic.Value   // "", "slow" or "deny"
	down    atomic.Bool    // cluster connections fail
}

func newIntelServer(t *testing.T, name string, logs bool, provider string, transmission aianalysis.LogTransmission) *intelServer {
	t.Helper()
	return newIntelServerFor(t, name, intelPods(), logs, provider, transmission)
}

func newIntelServerFor(t *testing.T, name string, pods []intelPod, logs bool, provider string, transmission aianalysis.LogTransmission) *intelServer {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	srv, fx := newIncidentFixture(t, "opscart", "minikube")
	s := &intelServer{Name: name, srv: srv, pods: pods}
	// Incidents are keyed as a scan keys them: standalone pods by pod.
	for _, p := range s.pods {
		inc := podIncident(p.pod.Namespace, p.pod.Name, p.issue, "high")
		if p.owner == "" {
			inc.Fingerprint = store.PodFingerprint(p.pod.Namespace, p.pod.Name, p.issue)
		}
		upsertIncidents(t, fx.db, p.cluster, inc)
	}
	s.mode.Store("")
	srv.logsEnabled = logs
	srv.kubectlContexts = map[string]string{"opscart": "opscart", "minikube": "minikube"}
	srv.podLogReader = s.readLog
	srv.kubeClientFor = func(cluster string, _ *apiCounters) (kubernetes.Interface, error) {
		if s.down.Load() {
			return nil, errors.New("synthetic connection refused")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		c, ok := s.clients[cluster]
		if !ok {
			return nil, errors.New("unknown cluster")
		}
		return c, nil
	}
	if provider != "" {
		p, err := aianalysis.NewAIProvider(aianalysis.Config{Enabled: true, Provider: aianalysis.ProviderOpenAI,
			APIKey: "FAKE-API-KEY-NEVER-DISPLAY", AllowLoopbackHTTP: true, Model: "fixture-model",
			BaseURL: provider + "/v1", Timeout: invProviderTimeout})
		if err != nil {
			t.Fatal(err)
		}
		srv.aiProvider, srv.aiRuntime = p, newWarRoomAIRuntime(aianalysis.ProviderOpenAI, "fixture-model")
		srv.incidentEvidenceEnabled, srv.logTransmission = true, transmission
	}
	s.reset()
	mux := http.NewServeMux()
	mux.Handle("/", srv.newMux())
	mux.HandleFunc("/__test/", s.control)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	s.URL = ts.URL
	return s
}

// reset restores every cluster's objects, scan and counters.
func (s *intelServer) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients, s.reads = map[string]*fake.Clientset{}, map[string]int{}
	s.mode.Store("")
	s.down.Store(false)
	for _, cluster := range []string{"opscart", "minikube"} {
		var objects []runtime.Object
		var pods []*corev1.Pod
		var events []*corev1.Event
		var replicaSets []*appsv1.ReplicaSet
		var stale []analyzer.StalePod
		for _, p := range s.pods {
			if p.cluster != cluster {
				continue
			}
			pod := p.pod.DeepCopy()
			objects, pods = append(objects, pod), append(pods, pod)
			for i := range p.events {
				objects, events = append(objects, &p.events[i]), append(events, &p.events[i])
			}
			if p.owner != "" {
				rs := investigationReplicaSet(pod.Namespace, pod.OwnerReferences[0].Name, p.owner)
				objects, replicaSets = append(objects, rs), append(replicaSets, rs)
			}
			if p.classified {
				audit := analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: p.events}, 7, time.Now())
				stale = append(stale, audit.StalePods...)
				continue
			}
			status := map[string]string{"crash_loop": "CrashLoopBackOff", "probe_failure": "ProbeFailure",
				"pod_startup_blocked": "PodStartupBlocked", "oomkilled": "OOMKilled"}[p.issue]
			stale = append(stale, analyzer.StalePod{Name: pod.Name, Namespace: pod.Namespace, Kind: analyzer.StalePodZombie,
				Status: status, Severity: "high", RestartCount: 3})
		}
		client := fake.NewSimpleClientset(objects...)
		client.PrependReactor("list", "events", invEventsByField(client))
		s.clients[cluster] = client
		now := time.Now()
		scan := scanWith(now, stale)
		scan.owners = ownership.NewIndex(replicaSets, []*batchv1.Job{})
		scan.podIdentities = scan.owners.ResolvePods(pods)
		workloads := map[string]models.WorkloadRef{}
		for key, id := range scan.podIdentities {
			if id.Evidence == ownership.Controlled {
				workloads[key] = models.WorkloadRef{Kind: id.Kind, Name: id.Name, Namespace: id.Namespace}
			}
		}
		scan.PodWorkloads = workloads
		scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex(pods, events, true, true, now)
		setReporting(s.srv, cluster, scan, now)
	}
}

// readLog serves a pod's synthetic log for one run and counts the read
// against the cluster whose client made it.
func (s *intelServer) readLog(ctx context.Context, client kubernetes.Interface, ns, pod string, o *corev1.PodLogOptions) ([]byte, error) {
	run := "current"
	if o.Previous {
		run = "previous"
	}
	cluster := ""
	s.mu.Lock()
	for name, c := range s.clients {
		if kubernetes.Interface(c) == client {
			cluster = name
		}
	}
	s.reads[cluster]++
	s.mu.Unlock()
	switch s.mode.Load().(string) {
	case "slow":
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case "deny":
		return nil, errors.New("synthetic stream reset")
	}
	for _, p := range s.pods {
		if p.cluster == cluster && p.pod.Namespace == ns && p.pod.Name == pod {
			if p.byID != nil {
				return kubeletLogReader(p.byID, nil)(ctx, client, ns, pod, o)
			}
			return p.logs[o.Container+"/"+run], nil
		}
	}
	return nil, errors.New("no such log")
}

// control is the test-only API: counters, log modes, and changes that make
// the page's investigation stale.
func (s *intelServer) control(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pods := func() kubernetes.Interface { s.mu.Lock(); defer s.mu.Unlock(); return s.clients[q.Get("cluster")] }
	ctx := context.Background()
	switch strings.TrimPrefix(r.URL.Path, "/__test/") {
	case "reset":
		s.reset()
	case "mode":
		s.mode.Store(q.Get("m"))
	case "down":
		s.down.Store(q.Get("on") == "1")
	case "restart", "advance": // restart: the selected run is gone; advance: the ended run is now the previous run
		c := pods()
		p, err := c.CoreV1().Pods(q.Get("ns")).Get(ctx, q.Get("pod"), metav1.GetOptions{})
		if err == nil {
			st := &p.Status.ContainerStatuses[0]
			switch ended := st.State.Terminated; {
			case strings.HasSuffix(r.URL.Path, "advance") && ended != nil:
				st.LastTerminationState.Terminated, st.ContainerID = ended, ""
				st.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			case ended != nil:
				st.RestartCount += 2
				next := *ended
				next.ContainerID += "-next"
				st.LastTerminationState.Terminated, st.ContainerID = &next, ""
				st.State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			default:
				st.RestartCount++
				if st.LastTerminationState.Terminated != nil {
					st.LastTerminationState.Terminated.ContainerID += "-next"
				}
			}
			_, err = c.CoreV1().Pods(p.Namespace).UpdateStatus(ctx, p, metav1.UpdateOptions{})
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "replace": // the pod is replaced under the same name
		c := pods()
		p, err := c.CoreV1().Pods(q.Get("ns")).Get(ctx, q.Get("pod"), metav1.GetOptions{})
		if err == nil {
			_ = c.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, metav1.DeleteOptions{})
			p.UID, p.ResourceVersion = p.UID+"-replacement", ""
			_, err = c.CoreV1().Pods(p.Namespace).Create(ctx, p, metav1.CreateOptions{})
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	case "inactive": // the finding left the latest scan
		state := s.srv.getState(q.Get("cluster"))
		state.mu.Lock()
		next := *state.scan
		audit := *next.wasteAudit
		audit.StalePods = nil
		for _, p := range state.scan.wasteAudit.StalePods {
			if p.Name != q.Get("pod") {
				audit.StalePods = append(audit.StalePods, p)
			}
		}
		next.wasteAudit = &audit
		state.scan = &next
		state.mu.Unlock()
	case "state":
		s.mu.Lock()
		defer s.mu.Unlock()
		// Every Kubernetes action the dashboard made, by cluster: the fake
		// clientset records them, the control API's own included.
		actions := map[string][]string{}
		for name, c := range s.clients {
			for _, a := range c.Actions() {
				actions[name] = append(actions[name], a.GetVerb()+" "+a.GetResource().Resource)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"actions": actions, "reads": s.reads})
		return
	default:
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// TestIntelligenceBrowser drives OpsCart Intelligence on the Evidence page
// in headless Chrome. It is opt-in, like the other browser checks:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run IntelligenceBrowser
//
// OPSCART_SCREENSHOTS=<dir> also writes review screenshots there.
func TestIntelligenceBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	provider := &invFakeProvider{}
	provider.mode.Store("")
	ps := httptest.NewServer(provider)
	defer ps.Close()
	servers := []*intelServer{
		newIntelServer(t, "local", true, "", ""),
		newIntelServer(t, "nologs", false, "", ""),
		newIntelServer(t, "ai-off", true, ps.URL, aianalysis.LogTransmissionOff),
		newIntelServer(t, "ai-signals", true, ps.URL, aianalysis.LogTransmissionSignals),
		newIntelServer(t, "ai-excerpts", true, ps.URL, aianalysis.LogTransmissionExcerpts),
	}
	config, _ := json.Marshal(map[string]any{"servers": servers, "provider": ps.URL})
	cmd := exec.Command(node, filepath.Join("testdata", "investigation_intelligence_browser.mjs"), chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic", "INTEL_FIXTURE="+string(config))
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
