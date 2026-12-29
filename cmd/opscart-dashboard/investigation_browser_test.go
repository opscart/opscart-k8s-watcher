package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Synthetic Evidence scenarios. Every name, image and log line is invented.
const (
	invNS        = "payments"
	invCheckout  = "checkout-api-7464f77dbb-nqk8k"
	invLedger    = "ledger-worker-5c9d7f6b8-q2w4e"
	invOrders    = "orders-api-6d8f9c7b5-r7t2y"
	invInventory = "inventory-sync-58c7d9f6b-x2k4p"
	invFraud     = "fraud-detection-6b7c8d9f5-vtrg5"
	invDeleted   = "billing-6f7d8c9b5-zz9qq"
	invWestPod   = "transcoder-5d8f7c9b6-xk2lp"
	invGateway   = "payments-gateway-7d9f8c6b4-m3n8p"
	// invIncomplete is a recreated pod whose container status Kubernetes has
	// not reported yet. It is in its own namespace so payments counts hold.
	invIncomplete   = "report-builder-6c8d7f9b5-p7r2k"
	invIncompleteNS = "reports"
)

// invSpringPrevious is the previous run of the Spring Boot scenario. One line
// carries markup that must render as text.
var invSpringPrevious = strings.Join([]string{
	"2026-12-18T16:55:09.101Z INFO  Starting CheckoutApplication v2.4.1 using Java 21",
	"2026-12-18T16:55:09.214Z INFO  The following 1 profile is active: \"prd\"",
	"2026-12-18T16:55:09.880Z WARN  Unable to read optional config file /config/override.yaml",
	"2026-12-18T16:55:10.002Z ERROR Application run failed",
	"2026-12-18T16:55:10.003Z       org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'paymentClient'",
	"2026-12-18T16:55:10.004Z       Caused by: java.lang.IllegalArgumentException: Could not resolve placeholder 'payments.base-url'",
	"2026-12-18T16:55:10.005Z INFO  request echo <script>window.__xss=1</script><img src=x onerror=\"window.__xss=2\">",
	"2026-12-18T16:55:10.006Z INFO  Process exiting with code 1",
	"",
}, "\n")

var invLogLines = map[string]string{
	invCheckout + "/app/current":      "2026-12-18T16:56:40.000Z INFO  Starting CheckoutApplication v2.4.1 using Java 21\n",
	invCheckout + "/app/previous":     invSpringPrevious,
	invLedger + "/worker/previous":    "2026-12-18T15:10:01.000Z INFO  Consuming ledger batch 8812 (25000 records)\n2026-12-18T15:10:44.000Z WARN  Heap usage 96% of 512 MiB\n",
	invLedger + "/worker/current":     "2026-12-18T15:12:02.000Z INFO  Consuming ledger batch 8813\n",
	invOrders + "/app/current":        "2026-12-18T16:40:00.000Z INFO  GET /ready 503 upstream pool exhausted\n2026-12-18T16:40:10.000Z INFO  GET /ready 503 upstream pool exhausted\n2026-12-18T16:40:20.000Z ERROR readiness check failed: 3 consecutive 503 responses\n",
	invFraud + "/app/previous":        "2026-12-18T14:01:00.000Z ERROR model file /models/fraud.onnx not found\n",
	invFraud + "/app/current":         "2026-12-18T14:03:00.000Z INFO  starting scorer\n",
	invFraud + "/istio-proxy/current": "2026-12-18T14:00:00.000Z info  Envoy proxy is ready\n",
}

// invLogScript controls the synthetic log endpoint between browser checks.
type invLogScript struct {
	mode     atomic.Value // "", "deny", "empty", "slow", "full"
	requests atomic.Int64
}

func (s *invLogScript) read(ctx context.Context, _ kubernetes.Interface, _, pod string, o *corev1.PodLogOptions) ([]byte, error) {
	s.requests.Add(1)
	run := "current"
	if o.Previous {
		run = "previous"
	}
	switch s.mode.Load().(string) {
	case "deny":
		return nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods/log"}, pod, errors.New("synthetic denial"))
	case "empty":
		return nil, nil
	case "full":
		var b strings.Builder
		for i := 0; i < int(investigationLogTailLines); i++ {
			fmt.Fprintf(&b, "2026-12-18T16:00:%02d.000Z INFO  synthetic line %03d\n", i%60, i)
		}
		return []byte(b.String()), nil
	case "slow":
		if run == "current" {
			select {
			case <-time.After(900 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if pod == invInventory {
		return nil, apierrors.NewBadRequest("container \"sync\" in pod is waiting to start: trying and failing to pull image")
	}
	return []byte(invLogLines[pod+"/"+o.Container+"/"+run]), nil
}

// invOwnedPod is controlled by ReplicaSet rs; the reference's UID matches
// investigationReplicaSet, so ownership resolves to its Deployment.
func invOwnedPod(name, rs string, spec corev1.PodSpec, status corev1.PodStatus, age time.Duration) *corev1.Pod {
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: invNS, Labels: map[string]string{"app": rs},
			UID:               types.UID(name + "-uid"),
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rs,
				UID: types.UID(invNS + "/" + rs), Controller: &controller}}},
		Spec: spec, Status: status,
	}
}

func invResources(cpuReq, cpuLim, memReq, memLim string) corev1.ResourceRequirements {
	r := corev1.ResourceRequirements{Requests: corev1.ResourceList{}, Limits: corev1.ResourceList{}}
	set := func(list corev1.ResourceList, name corev1.ResourceName, v string) {
		if v != "" {
			list[name] = resource.MustParse(v)
		}
	}
	set(r.Requests, corev1.ResourceCPU, cpuReq)
	set(r.Limits, corev1.ResourceCPU, cpuLim)
	set(r.Requests, corev1.ResourceMemory, memReq)
	set(r.Limits, corev1.ResourceMemory, memLim)
	return r
}

func invHTTPProbe(path string, port int) *corev1.Probe {
	return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: path, Port: intstr.FromInt(port)}},
		PeriodSeconds: 10, TimeoutSeconds: 1, FailureThreshold: 3}
}

// invOneFailure sets a threshold of one so the singular wording is exercised.
func invOneFailure(p *corev1.Probe) *corev1.Probe {
	p.FailureThreshold = 1
	return p
}

func invWaiting(name, reason string, restarts int32, last *corev1.ContainerStateTerminated) corev1.ContainerStatus {
	s := corev1.ContainerStatus{Name: name, RestartCount: restarts,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}}
	if last != nil {
		// The kubelet names every run it reports; the log viewer reads by it.
		last.ContainerID = fmt.Sprintf("containerd://%s-%d", name, restarts)
		s.LastTerminationState.Terminated = last
	}
	return s
}

// invEvent is a kubelet event about one container of a fixture pod, joined
// by the pod's UID as the API server reports it.
func invEvent(pod, container, typ, reason, msg string, count int32, ago time.Duration) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Name: pod + "." + strings.ToLower(reason), Namespace: invNS,
			UID: types.UID(pod + "." + strings.ToLower(reason))},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod, Namespace: invNS,
			UID: types.UID(pod + "-uid"), FieldPath: "spec.containers{" + container + "}"},
		Type: typ, Reason: reason, Message: msg, Count: count,
		Source:        corev1.EventSource{Component: "kubelet"},
		LastTimestamp: metav1.NewTime(time.Now().Add(-ago)),
	}
}

func invClusterObjects() []runtime.Object {
	finished := metav1.NewTime(time.Date(2026, 12, 18, 16, 55, 10, 0, time.UTC))
	checkout := invOwnedPod(invCheckout, "checkout-api-7464f77dbb", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "app", Image: "registry.example/checkout:2.4.1", Resources: invResources("100m", "500m", "128Mi", "512Mi"),
		ReadinessProbe: invHTTPProbe("/ready", 8080), LivenessProbe: invHTTPProbe("/live", 8080),
		EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "checkout-config"}}}},
	}}}, corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{
		invWaiting("app", "CrashLoopBackOff", 12, &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, FinishedAt: finished}),
	}}, 3*time.Hour)
	ledger := invOwnedPod(invLedger, "ledger-worker-5c9d7f6b8", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "worker", Image: "registry.example/ledger:1.9", Resources: invResources("250m", "", "256Mi", "512Mi"),
	}}}, corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{
		invWaiting("worker", "CrashLoopBackOff", 6, &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137,
			StartedAt: metav1.NewTime(time.Now().Add(-55 * time.Minute)), FinishedAt: metav1.NewTime(time.Now().Add(-50 * time.Minute))}),
	}}, 26*time.Hour)
	orders := invOwnedPod(invOrders, "orders-api-6d8f9c7b5", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "app", Image: "registry.example/orders:3.0", Resources: invResources("200m", "1", "256Mi", "1Gi"),
		ReadinessProbe: invOneFailure(invHTTPProbe("/ready", 8080)),
		StartupProbe:   &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "check --token synthetic"}}}, PeriodSeconds: 5},
	}}}, corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
		Name: "app", Ready: false, ContainerID: "containerd://orders-app-1", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(time.Now().Add(-25 * time.Minute))}},
	}}}, 90*time.Minute)
	inventory := invOwnedPod(invInventory, "inventory-sync-58c7d9f6b", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "sync", Image: "registry.example/inventory-sync:9.9.9-missing",
	}}}, corev1.PodStatus{Phase: corev1.PodPending, ContainerStatuses: []corev1.ContainerStatus{
		invWaiting("sync", "ImagePullBackOff", 0, nil),
	}}, 40*time.Minute)
	fraud := invOwnedPod(invFraud, "fraud-detection-6b7c8d9f5", corev1.PodSpec{Containers: []corev1.Container{
		{Name: "app", Image: "registry.example/fraud:5.1", Resources: invResources("500m", "2", "1Gi", "2Gi")},
		{Name: "istio-proxy", Image: "registry.example/proxy:1.22"},
	}}, corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{
		invWaiting("app", "CrashLoopBackOff", 4, &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 2}),
		{Name: "istio-proxy", Ready: true, ContainerID: "containerd://fraud-proxy-1", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
	}}, 5*time.Hour)
	// The liveness probe targets a path the app does not serve; the previous
	// run ended Completed with exit code 0 and the container is backing off.
	gateway := invOwnedPod(invGateway, "payments-gateway-7d9f8c6b4", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "gateway", Image: "registry.example/payments-gateway:4.2", Resources: invResources("250m", "1", "512Mi", "1Gi"),
		LivenessProbe: invHTTPProbe("/this-path-does-not-exist", 8080),
	}}}, corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{
		invWaiting("gateway", "CrashLoopBackOff", 1204, &corev1.ContainerStateTerminated{Reason: "Completed", ExitCode: 0,
			StartedAt: metav1.NewTime(time.Now().Add(-6 * time.Minute)), FinishedAt: metav1.NewTime(time.Now().Add(-4 * time.Minute))}),
	}}, 9*24*time.Hour)

	objects := []runtime.Object{checkout, ledger, orders, inventory, fraud, gateway,
		invEvent(invCheckout, "app", "Warning", "BackOff", "Back-off restarting failed container app in pod "+invCheckout, 12, 30*time.Second),
		invEvent(invCheckout, "app", "Normal", "Started", "Started container app", 13, 2*time.Minute),
		invEvent(invLedger, "worker", "Warning", "BackOff", "Back-off restarting failed container worker", 6, time.Minute),
		invEvent(invOrders, "app", "Warning", "Unhealthy", "Readiness probe failed: HTTP probe failed with statuscode: 503", 41, 20*time.Second),
		invEvent(invInventory, "sync", "Warning", "Failed", "Failed to pull image \"registry.example/inventory-sync:9.9.9-missing\": not found", 9, time.Minute),
		invEvent(invInventory, "sync", "Normal", "BackOff", "Back-off pulling image \"registry.example/inventory-sync:9.9.9-missing\"", 22, 40*time.Second),
		invEvent(invGateway, "gateway", "Warning", "Unhealthy", "Liveness probe failed: HTTP probe failed with statuscode: 404", 3612, 4*time.Minute+10*time.Second),
		// Routine events more recent than its only warning.
		invEvent(invGateway, "", "Normal", "Scheduled", "Successfully assigned the pod", 1, 50*time.Second),
		invEvent(invGateway, "gateway", "Normal", "Pulling", "Pulling image", 1, 40*time.Second),
		invEvent(invGateway, "gateway", "Normal", "Pulled", "Container image already present on machine", 1, 30*time.Second),
		invEvent(invGateway, "gateway", "Normal", "Created", "Created container", 1, 20*time.Second),
		invEvent(invGateway, "gateway", "Normal", "Started", "Started container", 1, 10*time.Second),
		invEvent(invGateway, "gateway", "Normal", "Killing", "Container gateway failed liveness probe, will be restarted", 1204, 4*time.Minute),
	}
	for _, rs := range []string{"checkout-api", "ledger-worker", "orders-api", "inventory-sync", "fraud-detection", "payments-gateway"} {
		for _, pod := range []*corev1.Pod{checkout, ledger, orders, inventory, fraud, gateway} {
			if strings.HasPrefix(pod.Name, rs+"-") {
				objects = append(objects, investigationReplicaSet(invNS, pod.OwnerReferences[0].Name, rs))
			}
		}
	}
	incomplete := invOwnedPod(invIncomplete, "report-builder-6c8d7f9b5", corev1.PodSpec{Containers: []corev1.Container{{
		Name: "builder", Image: "registry.example/report-builder:1.0"}}}, corev1.PodStatus{Phase: corev1.PodPending}, 2*time.Minute)
	incomplete.Namespace = invIncompleteNS
	incomplete.OwnerReferences[0].UID = types.UID(invIncompleteNS + "/report-builder-6c8d7f9b5")
	objects = append(objects, incomplete, investigationReplicaSet(invIncompleteNS, "report-builder-6c8d7f9b5", "report-builder"))
	return objects
}

// invEventsByField applies the involvedObject field selector the fake
// clientset otherwise ignores, so each pod sees only its own events.
func invEventsByField(client *fake.Clientset) k8stesting.ReactionFunc {
	return func(action k8stesting.Action) (bool, runtime.Object, error) {
		selector := action.(k8stesting.ListAction).GetListRestrictions().Fields
		obj, err := client.Tracker().List(corev1.SchemeGroupVersion.WithResource("events"),
			corev1.SchemeGroupVersion.WithKind("Event"), action.GetNamespace())
		if err != nil {
			return true, nil, err
		}
		list := obj.(*corev1.EventList)
		var kept []corev1.Event
		for _, e := range list.Items {
			if selector == nil || selector.Matches(fields.Set{"involvedObject.name": e.InvolvedObject.Name,
				"involvedObject.kind": e.InvolvedObject.Kind, "involvedObject.uid": string(e.InvolvedObject.UID)}) {
				kept = append(kept, e)
			}
		}
		list.Items = kept
		return true, list, nil
	}
}

func invNodeFinding() models.NodeConditionFinding {
	return models.NodeConditionFinding{NodeName: "worker-21", NodePool: "userpool", ConditionType: "DiskPressure",
		ConditionStatus: "True", Reason: "KubeletHasDiskPressure", Message: "kubelet has disk pressure",
		LastTransitionTime: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC),
		CorrelatedWorkloads: []models.CorrelatedWorkload{
			{Namespace: invNS, Kind: "Deployment", Name: "checkout-api", PodCount: 2},
			{Namespace: "inventory", Kind: "StatefulSet", Name: "db", PodCount: 3},
		}}
}

// investigationBrowserFixture serves "east" (reporting, every live scenario,
// node and namespace findings, a deleted pod's retained history) and "west"
// (stale, its live reads fail). Incidents use the store's real write path.
func investigationBrowserFixture(t *testing.T) (*server, *invLogScript, http.Handler) {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	srv, fx := newIncidentFixture(t, "east", "west")
	srv.logsEnabled = true
	logs := &invLogScript{}
	logs.mode.Store("")
	srv.podLogReader = logs.read

	east := fake.NewSimpleClientset(invClusterObjects()...)
	east.PrependReactor("list", "events", invEventsByField(east))
	west := fake.NewSimpleClientset()
	west.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	})
	srv.kubeClientFor = func(cluster string, _ *apiCounters) (kubernetes.Interface, error) {
		if cluster == "west" {
			return west, nil
		}
		return east, nil
	}

	node := invNodeFinding()
	upsertIncidents(t, fx.db, "east",
		podIncident(invNS, invCheckout, store.IssueCrashLoop, "critical"),
		podIncident(invNS, invLedger, store.IssueOOMKilled, "critical"),
		podIncident(invNS, invOrders, store.IssueProbeFailure, "high"),
		podIncident(invNS, invInventory, store.IssueImagePullBackOff, "high"),
		podIncident(invNS, invFraud, store.IssueCrashLoop, "critical"),
		podIncident(invNS, invGateway, store.IssueProbeFailure, "high"),
		podIncident(invNS, invDeleted, store.IssueCrashLoop, "critical"),
		podIncident(invIncompleteNS, invIncomplete, store.IssueCrashLoop, "critical"),
		podIncident("sandbox", "namespace", store.IssueUnprotectedNamespace, "high"),
		store.IncidentData{Fingerprint: store.Fingerprint("cluster", "Node", "worker-21", "DiskPressure"),
			Resource: "worker-21", IssueType: "DiskPressure", Severity: "high",
			DetailsJSON: nodeInvestigationDetailsJSON(t, "worker-21", "userpool", "DiskPressure", "True", node.CorrelatedWorkloads)},
	)
	westIncident := podIncident("media", invWestPod, store.IssueCrashLoop, "critical")
	westIncident.RestartCount = 9
	upsertIncidents(t, fx.db, "west", westIncident)

	now := time.Now()
	stale := func(name, status, severity string, restarts int32) analyzer.StalePod {
		return analyzer.StalePod{Name: name, Namespace: invNS, Kind: analyzer.StalePodZombie, Status: status,
			Severity: severity, RestartCount: restarts}
	}
	// Severities are the scan's own; the investigation page must show them,
	// not a constant. Orders is "medium" to cover a non-critical, non-high one.
	scan := scanWith(now, []analyzer.StalePod{
		stale(invCheckout, "CrashLoopBackOff", "critical", 12), stale(invLedger, "OOMKilled", "critical", 6),
		stale(invOrders, "ProbeFailure", "medium", 0), stale(invInventory, "ImagePullBackOff", "high", 0),
		stale(invFraud, "CrashLoopBackOff", "critical", 4), stale(invGateway, "ProbeFailure", "high", 1204),
		{Name: invIncomplete, Namespace: invIncompleteNS, Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical", RestartCount: 3},
	}, node)
	scan.netAudit = &analyzer.NetworkPolicyAudit{UnprotectedNamespaces: []analyzer.NamespaceNetworkStatus{
		{Name: "sandbox", PodCount: 8, RiskLevel: "HIGH"},
	}}
	setReporting(srv, "east", scan, now)
	setReporting(srv, "west", scanWith(now, []analyzer.StalePod{{Name: invWestPod, Namespace: "media",
		Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff"}}), now.Add(-2*staleAfter))

	h := http.NewServeMux()
	h.Handle("/", srv.newMux())
	// Test-only: switch the synthetic log responses and report request counts.
	h.HandleFunc("/__test/logs", func(w http.ResponseWriter, r *http.Request) {
		if mode, ok := r.URL.Query()["mode"]; ok {
			logs.mode.Store(mode[0])
		}
		fmt.Fprint(w, logs.requests.Load())
	})
	return srv, logs, h
}

// TestInvestigationBrowser drives the Evidence page in headless Chrome. It is
// opt-in, like the other browser checks:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run Browser
//
// OPSCART_SCREENSHOTS=<dir> also writes review screenshots there.
func TestInvestigationBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	_, _, h := investigationBrowserFixture(t)
	ts := httptest.NewServer(h)
	defer ts.Close()
	cmd := exec.Command(node, "testdata/investigation_browser.mjs", ts.URL, chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
