package main

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	corev1 "k8s.io/api/core/v1"
)

func TestNodePodProjectionMatchesPodCountSemantics(t *testing.T) {
	pods := []*corev1.Pod{
		fxPod("a", "running", "n1", corev1.PodRunning, 0, true),
		fxPod("a", "pending", "n1", corev1.PodPending, 0, false),
		fxPod("a", "done", "n1", corev1.PodSucceeded, 0, false),
		fxPod("a", "failed", "n1", corev1.PodFailed, 0, false),
		fxPod("a", "unscheduled", "", corev1.PodPending, 0, false),
	}
	projection, counts := buildNodePods(pods), countPodsByNode(pods)
	if len(projection["n1"]) != 2 || counts["n1"] != 2 {
		t.Fatalf("projection %d, counts %d; both must include only scheduled Running/Pending",
			len(projection["n1"]), counts["n1"])
	}
	for node, list := range projection {
		if len(list) != counts[node] {
			t.Fatalf("node %s: list %d != count %d", node, len(list), counts[node])
		}
	}
	if _, ok := projection[""]; ok {
		t.Fatal("unscheduled pods must not be attributed to any node")
	}
}

func TestNodePodProjectionRecordsRestartsAndUnreadyReason(t *testing.T) {
	pod := fxPod("a", "web", "n1", corev1.PodRunning, 7, false)
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "sidecar"})
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses,
		corev1.ContainerStatus{Name: "sidecar", Ready: true, RestartCount: 3})
	got := buildNodePods([]*corev1.Pod{pod})["n1"][0]
	if got.Restarts != 10 || got.ReadyContainers != 1 || got.TotalContainers != 2 || got.Reason != "CrashLoopBackOff" {
		t.Fatalf("projection = %+v", got)
	}
}

func TestNodePodProjectionIsSortedAndIndependentOfInput(t *testing.T) {
	pods := []*corev1.Pod{
		fxPod("b", "z", "n1", corev1.PodRunning, 0, true),
		fxPod("a", "y", "n1", corev1.PodRunning, 0, true),
		fxPod("a", "x", "n1", corev1.PodRunning, 0, true),
	}
	list := buildNodePods(pods)["n1"]
	if list[0].Name != "x" || list[1].Name != "y" || list[2].Name != "z" {
		t.Fatalf("order = %+v", list)
	}
	pods[0].Name = "mutated"
	if list[2].Name != "z" {
		t.Fatal("projection must not alias informer-owned pods")
	}
}

// buildClusterScan must derive the projection and the node inventory from the
// one snapshot, so list length, count and request evidence cannot disagree.
func TestBuildClusterScanNodePodsComeFromSameSnapshot(t *testing.T) {
	state := &dashboardState{costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}
	cs := clusterstate.NewClusterState("cluster-a")
	cs.Update(clusterstate.ClusterResources{
		Nodes: []*corev1.Node{fxNode("n1")},
		Pods: []*corev1.Pod{
			fxPod("a", "p1", "n1", corev1.PodRunning, 2, true),
			fxPod("a", "p2", "n1", corev1.PodSucceeded, 0, false),
		},
	})
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	scan := buildClusterScan(state, cs.Publish())
	if scan.nodePods == nil || len(scan.nodePods["n1"]) != 1 || scan.nodePodCounts["n1"] != 1 {
		t.Fatalf("projection %v counts %v", scan.nodePods, scan.nodePodCounts)
	}
	row := buildNodeRows("c", scan, fixtureNow)[0]
	if row.Pods != 1 || !row.PodsListed || !row.CPU.RequestKnown {
		t.Fatalf("row = %+v", row)
	}
	if got := scan.nodeInfos[0].CPURequested; got != 0.1 {
		t.Fatalf("request evidence came from a different pod set: %v", got)
	}
}
