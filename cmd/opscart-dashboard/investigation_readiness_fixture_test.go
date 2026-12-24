package main

import (
	"context"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Synthetic scenario, aligned with the planner's own fixtures: app and proxy
// start at T0 in one pod. app is running and unready. A kubelet readiness
// probe for app fails with HTTP 503 at T0+40s. Acquisition recorded pods and
// events at T0+45s; the assessment runs at T0+60s. Every value is synthetic.
var rt0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func rat(seconds int) time.Time { return rt0.Add(time.Duration(seconds) * time.Second) }

const (
	rCluster     = "cluster-a"
	rNamespace   = "shop"
	rPod         = "checkout-7d9f8b6c5d-x2k4q"
	rUID         = "uid-pod-1"
	rFingerprint = "shop/Workload/checkout/probe_failure"
	rSentinel    = "SENTINEL-c0ffee"
	rProbe503    = "Readiness probe failed: HTTP probe failed with statuscode: 503"
)

func runningStatus(name, id string, started time.Time, ready bool, restarts int32) corev1.ContainerStatus {
	return corev1.ContainerStatus{Name: name, ContainerID: id, Ready: ready, RestartCount: restarts,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{
			StartedAt: metav1.NewTime(started)}}}
}

// readinessPodFixture returns the scenario pod. Fields the projection must never
// retain carry the sentinel.
func readinessPodFixture() *corev1.Pod {
	secret := []corev1.EnvVar{{Name: "TOKEN", Value: rSentinel}}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: rNamespace, Name: rPod, UID: rUID,
			Annotations: map[string]string{"note": rSentinel},
			// A Deployment replica: controller-owned, so its incident key is
			// the legacy workload key rFingerprint (store.IncidentFingerprint).
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "checkout-7d9f8b6c5d",
				UID: "rs-checkout-7d9f8b6c5d", Controller: &[]bool{true}[0]}}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "app", Image: "registry/" + rSentinel, Env: secret,
				Command: []string{"run", "--token=" + rSentinel}},
			{Name: "proxy", Args: []string{rSentinel}},
		}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{
			runningStatus("app", "containerd://cid-app-1", rt0, false, 0),
			runningStatus("proxy", "containerd://cid-proxy-1", rt0, true, 0),
		}},
	}
}

// kubeletEvent is a kubelet Unhealthy Warning for the scenario pod.
func kubeletEvent(uid, fieldPath, message string, last time.Time) *corev1.Event {
	ev := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Namespace: rNamespace, Name: "ev-" + uid, UID: types.UID(uid),
			CreationTimestamp: metav1.NewTime(rat(1))},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: rNamespace, Name: rPod,
			UID: rUID, FieldPath: fieldPath},
		Type: corev1.EventTypeWarning, Reason: "Unhealthy", Message: message,
		Source: corev1.EventSource{Component: "kubelet"}, Count: 1,
	}
	if !last.IsZero() {
		ev.FirstTimestamp, ev.LastTimestamp = metav1.NewTime(last), metav1.NewTime(last)
	}
	return ev
}

func appProbe(uid string, seconds int) *corev1.Event {
	return kubeletEvent(uid, "spec.containers{app}", rProbe503, rat(seconds))
}

// readinessScan runs the real analysis pass over a synthetic snapshot.
func readinessScan(t *testing.T, cluster string, pods []*corev1.Pod, events []*corev1.Event) *clusterScan {
	t.Helper()
	state := &dashboardState{costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}
	cs := clusterstate.NewClusterState(cluster)
	cs.Update(clusterstate.ClusterResources{Pods: pods, PodWarningEvents: events})
	// A nil collection models a kind that was never acquired.
	if pods != nil {
		cs.SetResourceState(clusterstate.ResourcePods,
			clusterstate.ResourceState{Synced: true, ObservedAt: rat(45)})
	}
	if events != nil {
		cs.SetResourceState(clusterstate.ResourcePodWarningEvents,
			clusterstate.ResourceState{Synced: true, ObservedAt: rat(45)})
	}
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	return buildClusterScan(state, cs.Publish())
}

func readinessRequestFixture(logs ...logFinding) readinessRequest {
	return readinessRequest{cluster: rCluster, namespace: rNamespace, fingerprint: rFingerprint,
		pod: rPod, episode: investigation.Episode{FirstSeen: rat(40)}, now: rat(60),
		window: 30 * time.Second, budget: 3, logsEnabled: true, logs: logs}
}

// token401 is a classified application log line from app's current run.
func token401() logFinding {
	return logFinding{id: "token-1", kind: investigation.KindTokenFailure, cluster: rCluster,
		namespace: rNamespace, podUID: rUID, container: "app",
		containerID: "containerd://cid-app-1", lineAt: rat(35), attemptedAt: rat(50), status: 401}
}

func assessReadiness(t *testing.T, scan *clusterScan, req readinessRequest) investigation.Assessment {
	t.Helper()
	in, _, err := readinessInput(scan.readiness, req)
	if err != nil {
		t.Fatalf("readinessInput: %v", err)
	}
	out, err := investigation.Assess(context.Background(), in)
	if err != nil {
		t.Fatalf("Assess: %v", err)
	}
	return out
}

func readinessHasGap(out investigation.Assessment, code investigation.GapCode, id string) bool {
	for _, g := range out.Gaps {
		if g.Code != code {
			continue
		}
		if id == "" {
			return true
		}
		for _, s := range g.Support {
			if s == id {
				return true
			}
		}
	}
	return false
}

func readinessObservation(out investigation.Assessment, code investigation.Code) (investigation.Observation, bool) {
	for _, o := range out.Observations {
		if o.Code == code {
			return o, true
		}
	}
	return investigation.Observation{}, false
}
