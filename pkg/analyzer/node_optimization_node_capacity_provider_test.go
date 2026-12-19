package analyzer

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// providerNode is a Ready node whose identity labels follow one provider's
// conventions and whose allocatable resources are given exactly.
type providerNode struct {
	providerID string
	labels     map[string]string
}

var providerNodeShapes = map[string]providerNode{
	"aks": {providerID: "azure:///subscriptions/synthetic/vmss/%s", labels: map[string]string{
		"agentpool": "user", "kubernetes.azure.com/agentpool": "user", "kubernetes.azure.com/scalesetpriority": "regular",
		"node.kubernetes.io/instance-type": "Standard_D48as_v5",
	}},
	"eks": {providerID: "aws:///region-1a/i-%s", labels: map[string]string{
		"eks.amazonaws.com/nodegroup": "user", "eks.amazonaws.com/capacityType": "ON_DEMAND",
		"node.kubernetes.io/instance-type": "m6a.12xlarge",
	}},
	"gke": {providerID: "gce://synthetic-project/region-1a/%s", labels: map[string]string{
		"cloud.google.com/gke-nodepool": "user", "node.kubernetes.io/instance-type": "n2d-standard-48",
	}},
	"self-managed": {labels: map[string]string{"node.kubernetes.io/instance-type": "custom-48c"}},
}

func buildProviderNode(shape providerNode, name string, cpuMilli, memoryKi, pods int64) corev1.Node {
	labels := map[string]string{
		corev1.LabelHostname: name, corev1.LabelTopologyZone: "zone-1", corev1.LabelTopologyRegion: "region-1",
		corev1.LabelOSStable: "linux", corev1.LabelArchStable: "amd64",
	}
	for key, value := range shape.labels {
		labels[key] = value
	}
	providerID := ""
	if shape.providerID != "" {
		providerID = fmt.Sprintf(shape.providerID, name)
	}
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec:       corev1.NodeSpec{ProviderID: providerID},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{
				corev1.ResourceCPU:    *resource.NewMilliQuantity(cpuMilli, resource.DecimalSI),
				corev1.ResourceMemory: *resource.NewQuantity(memoryKi<<10, resource.BinarySI),
				corev1.ResourcePods:   *resource.NewQuantity(pods, resource.DecimalSI),
			},
			NodeInfo: corev1.NodeSystemInfo{Architecture: "amd64", OperatingSystem: "linux"},
		},
	}
}

// runProviderPipeline returns the summary and the only recommendation of a
// single-pool cluster.
func runProviderPipeline(t *testing.T, nodes []corev1.Node, pods []corev1.Pod) (NodeOptimizationSnapshotSummary, NodeOptimizationRecommendation) {
	t.Helper()
	infos := make([]models.NodeInfo, 0, len(nodes))
	for _, node := range nodes {
		infos = append(infos, NodeInfoFromNode(node))
	}
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		infos, pods, BuildNodeOptimizationSchedulingEvidence(infos, nodes), BuildNodeOptimizationStorageEvidence(nil, nil))
	recommendations := BuildNodeOptimizationRecommendations(summary, pods)
	if len(recommendations) != 1 {
		t.Fatalf("recommendations = %d, warnings = %v, want one pool", len(recommendations), summary.Warnings)
	}
	return summary, recommendations[0]
}

// The AKS system pool values supplied from production: two Standard_D4s_v3
// nodes about 4.13 MiB apart in allocatable memory.
func TestAKSSystemPoolAllocatableDifference(t *testing.T) {
	shape := providerNodeShapes["aks"]
	nodes := []corev1.Node{
		buildProviderNode(shape, "aks-system-t", 3860, 15611072, 30),
		buildProviderNode(shape, "aks-system-u", 3860, 15606844, 30),
	}
	pods := []corev1.Pod{capacityTestPod("ops", "agent", "aks-system-t", 500, 512<<20)}
	summary, got := runProviderPipeline(t, nodes, pods)
	if len(summary.Scenarios) != 1 || got.Classification != NodeOptimizationClassificationFeasible {
		t.Fatalf("classification = %s warnings %v, want the pool simulated", got.Classification, summary.Warnings)
	}
	if retained := summary.Scenarios[0].Simulation.CandidateMemoryCapacityBytes; retained != 15606844<<10 {
		t.Fatalf("retained memory after removing aks-system-t = %d, want aks-system-u's own %d", retained, int64(15606844)<<10)
	}
	if spread := got.NodeAllocatable.MemoryBytes.Max - got.NodeAllocatable.MemoryBytes.Min; spread != 4228<<10 {
		t.Fatalf("memory spread = %d bytes, want 4228 KiB", spread)
	}
}

// Equivalent Kubernetes resource evidence gives equivalent arithmetic and
// decisions whatever provider labels the nodes carry.
func TestNodeCapacityIsProviderIndependent(t *testing.T) {
	memoryKi := []int64{195444644, 195444636, 195444636, 195444640}
	build := func(provider string) ([]corev1.Node, []corev1.Pod) {
		var nodes []corev1.Node
		var pods []corev1.Pod
		for i, memory := range memoryKi {
			name := fmt.Sprintf("node-%d", i)
			nodes = append(nodes, buildProviderNode(providerNodeShapes[provider], name, 47420, memory, 110))
			for j := 0; j < 15; j++ {
				pods = append(pods, capacityTestPod("apps", fmt.Sprintf("w-%d-%02d", i, j), name, 900, 3<<30))
			}
		}
		return nodes, pods
	}

	baseNodes, basePods := build("aks")
	baseSummary, base := runProviderPipeline(t, baseNodes, basePods)
	if len(baseSummary.Scenarios) != 1 || base.EvaluatedCandidateCount == 0 {
		t.Fatalf("aks pool not simulated: warnings %v", baseSummary.Warnings)
	}
	for _, provider := range []string{"eks", "gke", "self-managed"} {
		t.Run(provider, func(t *testing.T) {
			nodes, pods := build(provider)
			summary, got := runProviderPipeline(t, nodes, pods)
			if len(summary.Scenarios) != 1 {
				t.Fatalf("pool not simulated: warnings %v", summary.Warnings)
			}
			if !reflect.DeepEqual(summary.Scenarios[0].Simulation, baseSummary.Scenarios[0].Simulation) ||
				!reflect.DeepEqual(got.CandidateOutcomes, base.CandidateOutcomes) || got.NodeAllocatable != base.NodeAllocatable ||
				got.CPUHeadroomMilli != base.CPUHeadroomMilli || got.MemoryHeadroomBytes != base.MemoryHeadroomBytes {
				t.Fatalf("%s arithmetic differs from aks:\n%+v\n%+v", provider, summary.Scenarios[0].Simulation, baseSummary.Scenarios[0].Simulation)
			}
		})
	}
}

// Pool discovery, not capacity modeling, limits nodes without an instance
// type label: they have no canonical pool identity and are not simulated.
// This pins the existing limitation so a change to it is deliberate.
func TestNodeCapacityRequiresCanonicalPoolIdentity(t *testing.T) {
	bare := providerNode{labels: map[string]string{}}
	nodes := []corev1.Node{buildProviderNode(bare, "metal-0", 16000, 65536000, 110), buildProviderNode(bare, "metal-1", 16000, 65530000, 110)}
	infos := []models.NodeInfo{NodeInfoFromNode(nodes[0]), NodeInfoFromNode(nodes[1])}
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		infos, nil, BuildNodeOptimizationSchedulingEvidence(infos, nodes), BuildNodeOptimizationStorageEvidence(nil, nil))
	if len(summary.Scenarios) != 0 || !strings.Contains(strings.Join(summary.Warnings, " "), "canonical pool identity is missing: instance type") {
		t.Fatalf("scenarios = %d warnings %v, want nodes excluded for missing instance type", len(summary.Scenarios), summary.Warnings)
	}
}
