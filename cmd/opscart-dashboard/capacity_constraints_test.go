package main

import (
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const capacitySensitive = "SENSITIVE"

// capacityStorageRecommendations runs the same builder chain as
// buildNodeOptimization over a small cluster: a user pool on Azure Files and
// a system pool whose monitoring Pod uses a zonal Azure Disk. Share names,
// secrets, volume handles and mount options contain capacitySensitive.
func capacityStorageRecommendations(t *testing.T) []analyzer.NodeOptimizationRecommendation {
	t.Helper()
	var infos []models.NodeInfo
	var nodes []corev1.Node
	for _, n := range []struct{ name, pool string }{{"system-0", "system"}, {"system-1", "system"}, {"user-0", "user"}, {"user-1", "user"}, {"user-2", "user"}} {
		infos = append(infos, models.NodeInfo{Name: n.name, NodePool: n.pool, VMSize: "Standard_D4s_v5", Region: "region-1", OS: "linux", Priority: "Regular", Provider: "azure", Architecture: "amd64", CPUCapacity: 4, MemGBCapacity: 16})
		nodes = append(nodes, corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: n.name, Labels: map[string]string{corev1.LabelHostname: n.name, corev1.LabelTopologyZone: "region-1-1", corev1.LabelTopologyRegion: "region-1"}}})
	}
	nodes = evidenceWiringReadyNodes(nodes)

	bind := func(namespace, name string, source corev1.PersistentVolumeSource, mode corev1.PersistentVolumeAccessMode) (corev1.PersistentVolumeClaim, corev1.PersistentVolume) {
		uid := types.UID("uid-" + namespace + "-" + name)
		claim := corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: uid},
			Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-" + name, AccessModes: []corev1.PersistentVolumeAccessMode{mode}},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		volume := corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-" + name},
			Spec: corev1.PersistentVolumeSpec{
				PersistentVolumeSource:        source,
				AccessModes:                   []corev1.PersistentVolumeAccessMode{mode},
				ClaimRef:                      &corev1.ObjectReference{Namespace: namespace, Name: name, UID: uid},
				PersistentVolumeReclaimPolicy: corev1.PersistentVolumeReclaimRetain,
				MountOptions:                  []string{"credentials=" + capacitySensitive},
			},
			Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
		}
		return claim, volume
	}
	files, filesPV := bind("apps", "shared", corev1.PersistentVolumeSource{AzureFile: &corev1.AzureFilePersistentVolumeSource{
		SecretName: capacitySensitive + "-secret", ShareName: capacitySensitive + "-share",
	}}, corev1.ReadWriteMany)
	disk, diskPV := bind("monitoring", "data", corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
		Driver: "disk.csi.azure.com", VolumeHandle: "/subscriptions/" + capacitySensitive + "/disks/data",
	}}, corev1.ReadWriteOnce)

	withClaim := func(pod corev1.Pod, claim string) corev1.Pod {
		pod.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim}}}}
		return pod
	}
	var pods []corev1.Pod
	for i := 0; i < 6; i++ {
		pods = append(pods, withClaim(evidenceWiringPod("apps", fmt.Sprintf("web-%d", i), fmt.Sprintf("user-%d", i%3), "200m", "256Mi"), "shared"))
	}
	pods = append(pods,
		withClaim(evidenceWiringPod("monitoring", "prometheus-0", "system-0", "500m", "2Gi"), "data"),
		evidenceWiringPod("kube-system", "coredns", "system-1", "100m", "128Mi"),
	)

	summary := analyzer.BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		infos, pods,
		analyzer.BuildNodeOptimizationSchedulingEvidence(infos, nodes),
		analyzer.BuildNodeOptimizationStorageEvidence([]corev1.PersistentVolumeClaim{files, disk}, []corev1.PersistentVolume{filesPV, diskPV}),
	)
	summary.Snapshot = analyzer.NodeOptimizationSnapshotMetadata{ClusterID: "one", Generation: 42}
	return analyzer.BuildNodeOptimizationRecommendations(summary, pods)
}

func capacityStorageRecommendation(t *testing.T, recommendations []analyzer.NodeOptimizationRecommendation, pool string) analyzer.NodeOptimizationRecommendation {
	t.Helper()
	for _, rec := range recommendations {
		if rec.PoolKey.PoolName == pool {
			return rec
		}
	}
	t.Fatalf("pool %q missing", pool)
	return analyzer.NodeOptimizationRecommendation{}
}

func renderCapacityPool(t *testing.T, recommendations []analyzer.NodeOptimizationRecommendation, rec analyzer.NodeOptimizationRecommendation) string {
	t.Helper()
	srv, _ := reviewServer(t, "one")
	scan := scanWithRecommendations(recommendations...)
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scan
	state.mu.Unlock()
	out := httptest.NewRecorder()
	srv.serveCapacitySimulation(out, httptest.NewRequest("GET", "/infrastructure?tab=capacity&cluster=one&pool_id="+url.QueryEscape(rec.PoolID), nil), "one", scan, false)
	return out.Body.String()
}

func TestCapacitySimulationRendersStructuredInsufficientEvidence(t *testing.T) {
	recommendations := capacityStorageRecommendations(t)
	user := capacityStorageRecommendation(t, recommendations, "user")
	if user.Classification != analyzer.NodeOptimizationClassificationFeasible {
		t.Fatalf("user pool = %q, want Azure Files workloads simulated", user.Classification)
	}
	system := capacityStorageRecommendation(t, recommendations, "system")
	body := renderCapacityPool(t, recommendations, system)
	detail := body[strings.Index(body, `class="capacity-detail-row"`):]
	detail = detail[:strings.Index(detail, "</details></td></tr>")]

	for _, want := range []string{
		"1 Pod has scheduling or storage constraints that OpsCart cannot fully evaluate",
		"Resource capacity observations are available. Placement feasibility remains unknown.",
		"Resource capacity observations",
		"This is not a placement result",
		`<table class="capacity-stack" aria-label="Resource capacity observations">`,
		"<th scope=\"row\">CPU</th><td data-label=\"Requested\">0.6 cores</td><td data-label=\"Usable\">8.0 cores</td>",
		"Tightest N−1 candidate",
		"Unmodeled constraints",
		"Affected: 1 Pod, 1 PVC, 1 PV, in 1 constraint group.",
		"csi:disk.csi.azure.com", "ReadWriteOnce",
		"Examples (1 of 1)", "monitoring/prometheus-0 · PVC monitoring/data · PV pv-data",
		"Direct evidence link",
		"Resource capacity observations compare requests with usable capacity only",
		"shared storage mounts, network access or credentials",
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("insufficient-evidence detail missing %q", want)
		}
	}
	for _, unwanted := range []string{"View all placements", "Remaining capacity after simulation", "modeled movable Pods placed", "skipped because", ">Feasible<"} {
		if strings.Contains(detail, unwanted) {
			t.Errorf("resource-only observation presented as a placement: found %q", unwanted)
		}
	}
	if strings.Contains(body, capacitySensitive) {
		t.Fatal("rendered evidence contains a storage secret, share name, volume handle or mount option")
	}
	if userBody := renderCapacityPool(t, recommendations, user); strings.Contains(userBody, capacitySensitive) || !strings.Contains(userBody, "Pods mount shared Azure Files volumes") {
		t.Fatal("feasible Azure Files pool must disclose unverified mounts and leak no storage secret")
	}
}

func TestCapacityCandidateFragmentShowsResourceOnlyColumns(t *testing.T) {
	recommendations := capacityStorageRecommendations(t)
	system := capacityStorageRecommendation(t, recommendations, "system")
	srv, _ := reviewServer(t, "one")
	state := srv.getState("one")
	state.mu.Lock()
	state.scan = scanWithRecommendations(recommendations...)
	state.mu.Unlock()
	out := httptest.NewRecorder()
	srv.handleCapacityCandidates(out, httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=one&generation=42&pool_id="+url.QueryEscape(system.PoolID), nil))
	body := out.Body.String()
	for _, want := range []string{"CPU left (resource-only)", "Required scheduling evidence unavailable", "3.4 cores left", "They do not evaluate scheduling or storage constraints"} {
		if !strings.Contains(body, want) {
			t.Errorf("candidate fragment missing %q: %s", want, body)
		}
	}
	stale := httptest.NewRecorder()
	srv.handleCapacityCandidates(stale, httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=one&generation=41&pool_id="+url.QueryEscape(system.PoolID), nil))
	if stale.Code != 409 {
		t.Fatalf("stale generation status = %d, want 409", stale.Code)
	}

	user := capacityStorageRecommendation(t, recommendations, "user")
	plain := httptest.NewRecorder()
	srv.handleCapacityCandidates(plain, httptest.NewRequest("GET", "/infrastructure/capacity-candidates?cluster=one&generation=42&pool_id="+url.QueryEscape(user.PoolID), nil))
	if strings.Contains(plain.Body.String(), "resource-only") {
		t.Fatal("a simulated pool must not show resource-only columns")
	}
}

func TestCapacityConstraintViewsReportOmissions(t *testing.T) {
	evidence := analyzer.NodeOptimizationConstraintEvidence{
		AffectedPodCount: 120, OmittedGroupCount: 3, OmittedGroupPodCount: 20, Truncated: true,
		Groups: []analyzer.NodeOptimizationConstraintGroup{{BlockerCode: "unsupported_hard_scheduling_constraint", Constraint: "custom scheduler", PodCount: 100}},
	}
	view := buildCapacityConstraints(evidence)
	if view.OmittedNote != "3 more constraint groups covering 20 Pods are counted but not listed." || view.Counts != "Affected: 120 Pods, 0 PVCs, 0 PVs, in 4 constraint groups." {
		t.Fatalf("view = %+v", view)
	}
	if codes := capacityConstraintBlockerCodes(evidence); len(codes) != 0 {
		t.Fatalf("with omitted groups every summary warning stays visible, got %v", codes)
	}
	evidence.UntrackedPodCount = 5
	if note := buildCapacityConstraints(evidence).OmittedNote; note != "25 Pods in further constraint groups are counted but not listed." {
		t.Fatalf("untracked note = %q", note)
	}

	observation := buildCapacityObservation(&analyzer.NodeOptimizationCapacityObservation{
		NodeCount: 2, AvailableNodeCount: 2,
		CPU:      analyzer.NodeOptimizationCapacityMetric{Known: true, Requested: 5000, Usable: 6000},
		Memory:   analyzer.NodeOptimizationCapacityMetric{OmittedReason: "usable capacity: the sum exceeds the int64 representable range"},
		PodSlots: analyzer.NodeOptimizationCapacityMetric{Known: true, Requested: 3, Usable: 20},
		Candidates: []analyzer.NodeOptimizationCapacityCandidate{
			{RemovedNode: "a", RemainingCPUMilli: -2000, RemainingPodSlots: 7},
			{RemovedNode: "b", RemainingCPUMilli: 1000, RemainingPodSlots: 7},
		},
	})
	if len(observation.Rows) != 2 || observation.Rows[0].Tightest != "2.0 cores short without a" || observation.Rows[1].Tightest != "7 left without a" {
		t.Fatalf("rows = %+v", observation.Rows)
	}
	if len(observation.Omitted) != 1 || !strings.Contains(observation.Omitted[0], "Memory is not shown: usable capacity") {
		t.Fatalf("omitted = %+v", observation.Omitted)
	}
}
