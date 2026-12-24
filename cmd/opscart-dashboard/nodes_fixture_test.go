package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Synthetic fixtures for the Nodes page. Names are generic; nothing here
// refers to a real cluster.

var fixtureNow = time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)

type fxNodeOpt func(*corev1.Node)

func fxNode(name string, opts ...fxNodeOpt) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name,
			CreationTimestamp: metav1.NewTime(fixtureNow.Add(-111 * 24 * time.Hour)),
			Labels:            map[string]string{"kubernetes.io/arch": "amd64"}},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.35.1", OSImage: "Example Linux 24.04 LTS",
				ContainerRuntimeVersion: "containerd://1.7.2"},
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				{Type: corev1.NodeMemoryPressure, Status: corev1.ConditionFalse},
				{Type: corev1.NodeDiskPressure, Status: corev1.ConditionFalse},
				{Type: corev1.NodePIDPressure, Status: corev1.ConditionFalse},
			},
		},
	}
	for _, opt := range opts {
		opt(n)
	}
	return n
}

func fxCondition(t corev1.NodeConditionType, status corev1.ConditionStatus, reason, msg string) fxNodeOpt {
	return func(n *corev1.Node) {
		for i, c := range n.Status.Conditions {
			if c.Type == t {
				n.Status.Conditions = append(n.Status.Conditions[:i], n.Status.Conditions[i+1:]...)
				break
			}
		}
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{Type: t, Status: status,
			Reason: reason, Message: msg, LastTransitionTime: metav1.NewTime(fixtureNow.Add(-time.Hour))})
	}
}

func fxPod(ns, name, node string, phase corev1.PodPhase, restarts int32, ready bool) *corev1.Pod {
	status := corev1.ContainerStatus{Name: "app", Ready: ready, RestartCount: restarts}
	if !ready && phase == corev1.PodRunning {
		status.State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.PodSpec{NodeName: node, Containers: []corev1.Container{{Name: "app",
			Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
				corev1.ResourceCPU: resource.MustParse("100m")}}}}},
		Status: corev1.PodStatus{Phase: phase, ContainerStatuses: []corev1.ContainerStatus{status}},
	}
}

func fxInfo(name, pool, zone string, cpuReq, cpuAlloc, memReq, memAlloc float64) models.NodeInfo {
	return models.NodeInfo{Name: name, NodePool: pool, Zone: zone, CPURequested: cpuReq,
		CPUCapacity:    cpuAlloc,
		MemGBRequested: memReq, MemGBCapacity: memAlloc}
}

// fxScan builds a scan the way buildClusterScan does for the node fields:
// counts and the projection come from the same pod list.
func fxScan(nodes []*corev1.Node, infos []models.NodeInfo, pods []*corev1.Pod) *clusterScan {
	return &clusterScan{
		report:        &models.CloudCostReport{Timestamp: fixtureNow, ClusterName: "fixture"},
		nodes:         nodes,
		nodeInfos:     infos,
		nodePodCounts: countPodsByNode(pods),
		nodePods:      buildNodePods(pods),
		PodWorkloads:  map[string]models.WorkloadRef{},
		wasteAudit:    &analyzer.WasteAudit{},
	}
}

func (s *clusterScan) own(kind, name string, pods ...*corev1.Pod) {
	for _, p := range pods {
		ref := models.WorkloadRef{Kind: kind, Name: name, Namespace: p.Namespace}
		s.PodWorkloads[p.Namespace+"/"+p.Name] = ref
		if s.podIdentities == nil {
			s.podIdentities = map[string]ownership.Identity{}
		}
		s.podIdentities[p.Namespace+"/"+p.Name] = controlledIdentities(map[string]models.WorkloadRef{"": ref})[""]
	}
}

func (s *clusterScan) zombie(p *corev1.Pod, status string) {
	s.wasteAudit.StalePods = append(s.wasteAudit.StalePods, analyzer.StalePod{
		Name: p.Name, Namespace: p.Namespace, Kind: analyzer.StalePodZombie, Status: status,
		RestartCount: p.Status.ContainerStatuses[0].RestartCount, Severity: map[string]string{
			"CrashLoopBackOff": "critical", "ProbeFailure": "high"}[status]})
}

func fxFillers(node string, n int) []*corev1.Pod {
	var pods []*corev1.Pod
	for i := 0; i < n; i++ {
		pods = append(pods, fxPod("platform", fmt.Sprintf("%s-agent-%02d", node, i), node,
			corev1.PodRunning, 0, true))
	}
	return pods
}

// fxAlpha mirrors the approved layout: one node with a probe failure and a
// crash loop plus a healthy pod. Beta shares the node name "shared-node"
// with alpha so cross-cluster identity can be tested.
func fxAlpha() *clusterScan {
	checkout := fxPod("payments", "checkout-api-7d9f-x1", "alpha-n02", corev1.PodRunning, 34409, true)
	token := fxPod("auth", "token-service-5c6b-q2", "alpha-n02", corev1.PodRunning, 17414, false)
	inventory := fxPod("inventory", "inventory-api-6b8d-z3", "alpha-n02", corev1.PodRunning, 0, true)
	pods := append(fxFillers("alpha-n01", 22), fxFillers("alpha-n03", 20)...)
	pods = append(pods, fxFillers("alpha-n02", 17)...)
	pods = append(pods, checkout, token, inventory, fxPod("jobs", "batch-1", "alpha-n02",
		corev1.PodSucceeded, 0, false),
		fxPod("jobs", "pending-1", "", corev1.PodPending, 0, false))
	scan := fxScan([]*corev1.Node{
		fxNode("alpha-n01"),
		fxNode("alpha-n02", func(n *corev1.Node) {
			n.Labels["topology.kubernetes.io/zone"] = "zone-a"
			n.Labels["node-role.kubernetes.io/worker"] = ""
		}),
		fxNode("alpha-n03", fxCondition(corev1.NodeMemoryPressure, corev1.ConditionTrue,
			"KubeletHasInsufficientMemory", "memory is low")),
		fxNode("shared-node"),
	}, []models.NodeInfo{
		fxInfo("alpha-n01", "default", "zone-a", 1.12, 4, 6.5, 16),
		fxInfo("alpha-n02", "default", "zone-a", 1.44, 4, 8.3, 16),
		fxInfo("alpha-n03", "batch", "zone-b", 1.24, 4, 7.5, 16),
		fxInfo("shared-node", "default", "zone-b", 0.2, 4, 1, 16),
	}, pods)
	scan.own("Deployment", "checkout-api", checkout)
	scan.own("Deployment", "token-service", token)
	scan.own("Deployment", "inventory-api", inventory)
	scan.zombie(checkout, "ProbeFailure")
	scan.zombie(token, "CrashLoopBackOff")
	return scan
}

func fxBeta() *clusterScan {
	return fxScan([]*corev1.Node{fxNode("beta-n01"), fxNode("shared-node")}, []models.NodeInfo{
		fxInfo("beta-n01", "default", "", 0.45, 2, 2.1, 8),
		fxInfo("shared-node", "default", "zone-c", 0.1, 2, 0.5, 8),
	}, append(fxFillers("beta-n01", 12), fxFillers("shared-node", 4)...))
}

// fxServer returns a server whose clusters are already published and
// reporting, without any Kubernetes access.
func fxServer(scans map[string]*clusterScan, order ...string) *server {
	srv := &server{clusterList: order, states: map[string]*dashboardState{},
		kubectlContexts: map[string]string{}}
	for name, scan := range scans {
		srv.states[name] = &dashboardState{ctx: name, scan: scan,
			observation: scanObservation{CompletedAt: time.Now()}}
	}
	return srv
}

func fxRecord(srv *server, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	srv.requireConfiguredCluster(srv.withStaleNotice(fxMux(srv))).ServeHTTP(w,
		httptest.NewRequest("GET", target, nil))
	return w
}

func fxGet(t *testing.T, srv *server, target string) (int, string) {
	t.Helper()
	w := fxRecord(srv, target)
	return w.Code, w.Body.String()
}

func fxMux(srv *server) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/infrastructure", srv.handleInfrastructurePage)
	mux.HandleFunc("/infrastructure/node-pods", srv.handleNodePods)
	mux.HandleFunc("/infrastructure/node-incidents", srv.handleNodeIncidents)
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	for _, path := range []string{"/investigate", "/incidents", "/warroom", "/fleet", "/"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "<h1>destination %s</h1><pre>%s</pre>", r.URL.Path, r.URL.RawQuery)
		})
	}
	return mux
}

// TestServeNodesFixture serves the synthetic fixtures for manual and
// screenshot review. It does nothing unless OPSCART_NODES_FIXTURE_ADDR is set.
func TestServeNodesFixture(t *testing.T) {
	addr := os.Getenv("OPSCART_NODES_FIXTURE_ADDR")
	if addr == "" {
		t.Skip("set OPSCART_NODES_FIXTURE_ADDR to serve the Nodes fixtures")
	}
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha(), "beta": fxBeta()}, "alpha", "beta")
	srv.kubectlContexts = map[string]string{"alpha": "alpha-context"}
	if os.Getenv("OPSCART_NODES_FIXTURE_DEGRADED") != "" {
		srv.clusterList = []string{"gamma", "alpha", "delta", "beta"}
		srv.states["gamma"] = &dashboardState{ctx: "gamma", initFailure: acquisition.FailureCredential}
		srv.states["delta"] = &dashboardState{ctx: "delta", scan: fxBeta(),
			observation: scanObservation{CompletedAt: time.Now().Add(-time.Hour)}}
	}
	t.Fatal(http.ListenAndServe(addr, srv.requireConfiguredCluster(srv.withStaleNotice(fxMux(srv)))))
}
