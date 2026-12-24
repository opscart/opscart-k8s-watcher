package analyzer

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func ownedPod(namespace, name, ownerKind, ownerName string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			OwnerReferences: []metav1.OwnerReference{
				{Kind: ownerKind, Name: ownerName, UID: types.UID(namespace + "/" + ownerName), Controller: boolPtr(true)},
			},
		},
	}
}

// replicaSetOf is the ReplicaSet a pod built by ownedPod(..., "ReplicaSet",
// name) references, controlled by Deployment deployment.
func replicaSetOf(namespace, name, deployment string) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Name: name, Namespace: namespace, UID: types.UID(namespace + "/" + name),
		OwnerReferences: []metav1.OwnerReference{
			{Kind: "Deployment", Name: deployment, UID: types.UID(namespace + "/" + deployment), Controller: boolPtr(true)},
		},
	}}
}

func TestWorkloadsFromPods(t *testing.T) {
	pods := []corev1.Pod{
		// Two replicas of the same Deployment — must dedupe to one entry,
		// resolved through the ReplicaSet's own controller reference.
		ownedPod("payments", "payments-api-7d8f9c6b5-abc12", "ReplicaSet", "payments-api-7d8f9c6b5"),
		ownedPod("payments", "payments-api-7d8f9c6b5-def34", "ReplicaSet", "payments-api-7d8f9c6b5"),
		// StatefulSet-owned pods use the owner name verbatim (no suffix to strip).
		ownedPod("payments", "redis-0", "StatefulSet", "redis"),
		ownedPod("payments", "redis-1", "StatefulSet", "redis"),
		// DaemonSet-owned pod, different namespace.
		ownedPod("kube-system", "node-exporter-xz9kq", "DaemonSet", "node-exporter"),
		// Job-owned pod — not a Deployment/StatefulSet/DaemonSet, excluded.
		ownedPod("payments", "migrate-abc12", "Job", "migrate"),
		// Bare pod, no owner at all — excluded.
		{ObjectMeta: metav1.ObjectMeta{Name: "debug-shell", Namespace: "payments"}},
		// Same Deployment name in a different namespace — must stay distinct.
		ownedPod("checkout", "payments-api-9f1a2b3c4-zzz99", "ReplicaSet", "payments-api-9f1a2b3c4"),
	}
	owners := ownership.NewIndex([]*appsv1.ReplicaSet{
		replicaSetOf("payments", "payments-api-7d8f9c6b5", "payments-api"),
		replicaSetOf("checkout", "payments-api-9f1a2b3c4", "payments-api"),
	}, nil)

	got := workloadsFromPods(pods, owners)

	want := []models.WorkloadRef{
		{Name: "payments-api", Kind: "Deployment", Namespace: "checkout"},
		{Name: "node-exporter", Kind: "DaemonSet", Namespace: "kube-system"},
		{Name: "payments-api", Kind: "Deployment", Namespace: "payments"},
		{Name: "redis", Kind: "StatefulSet", Namespace: "payments"},
	}

	if len(got) != len(want) {
		t.Fatalf("expected %d workloads, got %d: %+v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %+v, want %+v (full: %+v)", i, got[i], want[i], got)
		}
	}
}

func TestWorkloadsFromPods_EmptyInput(t *testing.T) {
	if got := workloadsFromPods(nil, nil); len(got) != 0 {
		t.Fatalf("expected empty, got %+v", got)
	}
}

// Without ReplicaSet evidence the Deployment is never guessed from the
// ReplicaSet's name: the pod is attributed to its verified ReplicaSet, which
// is not a rolled-up kind.
func TestWorkloadsFromPodsWithoutReplicaSetEvidenceDoesNotGuessDeployment(t *testing.T) {
	pods := []corev1.Pod{ownedPod("payments", "payments-api-7d8f9c6b5-abc12", "ReplicaSet", "payments-api-7d8f9c6b5")}
	if got := workloadsFromPods(pods, nil); len(got) != 0 {
		t.Fatalf("workloads = %+v, want none without ReplicaSet evidence", got)
	}
	ref, ok := podWorkloadMap(pods, nil)["payments/payments-api-7d8f9c6b5-abc12"]
	if !ok || ref.Kind != "ReplicaSet" || ref.Name != "payments-api-7d8f9c6b5" {
		t.Fatalf("pod workload = %+v, ok=%v; want ReplicaSet/payments-api-7d8f9c6b5", ref, ok)
	}
}

func boolPtr(b bool) *bool { return &b }

// ownedPodMulti builds a pod with multiple OwnerReferences, letting the
// caller mark exactly one as the controller — mirrors what the real
// Kubernetes API can return (rare, but not disallowed) and is the scenario
// workloadRefForPod's Controller-preference logic exists for.
func ownedPodMulti(namespace, name string, refs ...metav1.OwnerReference) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, OwnerReferences: refs},
	}
}

func TestWorkloadRefForPodPrefersExplicitController(t *testing.T) {
	// The controller (StatefulSet) is listed SECOND — a naive "first Kind
	// match" would have picked the non-controlling ReplicaSet reference
	// instead. This is exactly the "OwnerReferences[0] is not necessarily
	// the controlling owner" gap identified during review.
	pod := ownedPodMulti("payments", "redis-0",
		metav1.OwnerReference{Kind: "ReplicaSet", Name: "stale-rs-abc12", UID: "rs", Controller: boolPtr(false)},
		metav1.OwnerReference{Kind: "StatefulSet", Name: "redis", UID: "sts", Controller: boolPtr(true)},
	)
	ref, ok := workloadRefForPod(pod, nil)
	if !ok || ref != (models.WorkloadRef{Name: "redis", Kind: "StatefulSet", Namespace: "payments"}) {
		t.Fatalf("workloadRefForPod = %+v, ok=%v; want the StatefulSet (explicit controller), not the non-controlling ReplicaSet", ref, ok)
	}
}

func TestWorkloadRefForPodControllerNotARollupKind(t *testing.T) {
	// The controller is explicitly a Job (not rolled up). Even though a
	// second, non-controlling reference happens to be a StatefulSet, the
	// pod must NOT be attributed to it — the controller is authoritative,
	// and falling back to an unrelated non-controlling reference would be
	// its own misattribution bug.
	pod := ownedPodMulti("batch", "worker-0",
		metav1.OwnerReference{Kind: "Job", Name: "worker-job", UID: "job", Controller: boolPtr(true)},
		metav1.OwnerReference{Kind: "StatefulSet", Name: "worker", UID: "sts", Controller: boolPtr(false)},
	)
	ref, ok := workloadRefForPod(pod, nil)
	if !ok || ref.Kind != "Job" || ref.Name != "worker-job" {
		t.Fatalf("workloadRefForPod = %+v, ok=%v; want the controlling Job", ref, ok)
	}
	if got := workloadsFromPods([]corev1.Pod{pod}, nil); len(got) != 0 {
		t.Fatalf("workloads = %+v; a Job is not a rolled-up kind", got)
	}
}

// A reference without Controller: true does not establish a workload. This
// used to fall back to the first recognized kind.
func TestWorkloadRefForPodIgnoresNonControllerReferences(t *testing.T) {
	pod := ownedPodMulti("payments", "redis-0",
		metav1.OwnerReference{Kind: "StatefulSet", Name: "redis", UID: "sts"})
	if ref, ok := workloadRefForPod(pod, nil); ok {
		t.Fatalf("workloadRefForPod = %+v; want no workload from a non-controller reference", ref)
	}
}

func TestPodWorkloadMap(t *testing.T) {
	pods := []corev1.Pod{
		ownedPod("monitoring", "prometheus-0", "StatefulSet", "prometheus"),
		ownedPod("apps", "worker-0", "ReplicaSet", "worker-0-7d8f9c6b5"),
		{ObjectMeta: metav1.ObjectMeta{Name: "bare-pod", Namespace: "default"}}, // no owner
	}
	owners := ownership.NewIndex([]*appsv1.ReplicaSet{replicaSetOf("apps", "worker-0-7d8f9c6b5", "worker-0")}, nil)
	got := podWorkloadMap(pods, owners)

	if ref, ok := got["monitoring/prometheus-0"]; !ok || ref != (models.WorkloadRef{Name: "prometheus", Kind: "StatefulSet", Namespace: "monitoring"}) {
		t.Errorf("monitoring/prometheus-0 = %+v, ok=%v; want prometheus/StatefulSet", ref, ok)
	}
	// This is the exact naming-collision scenario: a Deployment literally
	// named "worker-0". The map must record the CONFIRMED owner
	// ("worker-0", Deployment) for this pod, distinct from any unrelated
	// StatefulSet that might also be named "worker" in the same namespace —
	// nothing in this map depends on name comparison at lookup time.
	if ref, ok := got["apps/worker-0"]; !ok || ref.Kind != "Deployment" || ref.Name != "worker-0" {
		t.Errorf("apps/worker-0 = %+v, ok=%v; want Deployment/worker-0", ref, ok)
	}
	if _, ok := got["default/bare-pod"]; ok {
		t.Error("bare pod with no owner should not appear in the map")
	}
	if len(got) != 2 {
		t.Errorf("expected 2 entries (bare pod excluded), got %d: %+v", len(got), got)
	}
}

// ── AnalyzeResources: docs/08 Phase 4D.1's acquisition/analysis split.
// AnalyzeClusterResources (client-based, CLI + legacy dashboard scan) now
// delegates to AnalyzeResources after its own LIST calls — these tests
// prove that extraction preserved the original algorithm's behavior
// ("existing Resource Analyzer outputs remain equivalent for identical
// inputs"), since there is only one analysis implementation to test now. ──

func podWithRequest(namespace, name, ownerKind, ownerName, cpu, memory string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			OwnerReferences: []metav1.OwnerReference{
				{Kind: ownerKind, Name: ownerName, UID: types.UID(namespace + "/" + ownerName), Controller: boolPtr(true)},
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse(cpu),
						corev1.ResourceMemory: resource.MustParse(memory),
					},
				},
			}},
		},
	}
}

func TestAnalyzeResourcesComputesCapacityWorkloadsAndNamespaceUsage(t *testing.T) {
	nodes := []corev1.Node{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Status: corev1.NodeStatus{
				Allocatable: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("4"),
					corev1.ResourceMemory: resource.MustParse("16Gi"),
				},
			},
		},
	}
	pods := []corev1.Pod{
		podWithRequest("payments", "payments-api-7d8f9c6b5-abc12", "ReplicaSet", "payments-api-7d8f9c6b5", "1", "2Gi"),
	}

	owners := ownership.NewIndex([]*appsv1.ReplicaSet{replicaSetOf("payments", "payments-api-7d8f9c6b5", "payments-api")}, nil)
	analysis := AnalyzeResourcesWithOwners(pods, nodes, "", owners)

	if analysis.TotalCPUCores != 4 {
		t.Fatalf("TotalCPUCores = %v, want 4", analysis.TotalCPUCores)
	}
	if analysis.TotalMemoryGB != 16 {
		t.Fatalf("TotalMemoryGB = %v, want 16", analysis.TotalMemoryGB)
	}
	if analysis.TotalCPURequested != 1 {
		t.Fatalf("TotalCPURequested = %v, want 1", analysis.TotalCPURequested)
	}
	if len(analysis.Workloads) != 1 || analysis.Workloads[0].Name != "payments-api" {
		t.Fatalf("Workloads = %+v, want one payments-api workload", analysis.Workloads)
	}
	if len(analysis.PodWorkloads) != 1 {
		t.Fatalf("PodWorkloads = %+v, want one entry", analysis.PodWorkloads)
	}
	if len(analysis.Namespaces) != 1 || analysis.Namespaces[0].PodCount != 1 {
		t.Fatalf("Namespaces = %+v, want one namespace with 1 pod", analysis.Namespaces)
	}
}

func TestAnalyzeResourcesFiltersPodsByNamespace(t *testing.T) {
	pods := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "payments"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "checkout"}},
	}

	analysis := AnalyzeResources(pods, nil, "payments")

	if len(analysis.Namespaces) != 1 || analysis.Namespaces[0].Name != "payments" {
		t.Fatalf("Namespaces = %+v, want only payments", analysis.Namespaces)
	}
}

func TestAnalyzeResourcesEmptyNamespaceIsClusterWide(t *testing.T) {
	pods := []corev1.Pod{
		{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "payments"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: "checkout"}},
	}

	analysis := AnalyzeResources(pods, nil, "")

	if len(analysis.Namespaces) != 2 {
		t.Fatalf("Namespaces = %+v, want both payments and checkout with an empty namespace filter", analysis.Namespaces)
	}
}
