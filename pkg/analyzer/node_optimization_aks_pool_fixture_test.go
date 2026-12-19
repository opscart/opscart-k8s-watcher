package analyzer

import (
	"fmt"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// aksUserPoolAllocatableMemoryKi is allocatable memory reported by four
// Standard_D48as_v5 nodes of one AKS user pool (8 KiB apart), and an
// explicitly synthetic fifth value inside that range: the fifth node's
// values were not captured. Every node reports 47420m CPU and 110 Pods.
var aksUserPoolAllocatableMemoryKi = []int64{195444644, 195444636, 195444636, 195444640, 195444640}

// setNodeAllocatable records CPU and memory in Node.Status.Allocatable and
// derives NodeInfo exactly as NodeInfoFromNode does.
func setNodeAllocatable(info *models.NodeInfo, node *corev1.Node, cpuMilli, memoryKi int64) {
	cpu := *resource.NewMilliQuantity(cpuMilli, resource.DecimalSI)
	memory := *resource.NewQuantity(memoryKi<<10, resource.BinarySI)
	node.Status.Allocatable[corev1.ResourceCPU] = cpu
	node.Status.Allocatable[corev1.ResourceMemory] = memory
	info.CPUCapacity = float64(cpu.MilliValue()) / 1000.0
	info.MemGBCapacity = float64(memory.Value()) / (1024 * 1024 * 1024)
}

// syntheticAKSUserPool is shaped like the AKS user pool that CAP-01 reported
// as insufficient evidence with no candidate evaluated: five Ready nodes
// with the allocatable resources above,
// twelve DaemonSets (60 Pods, one with a host port), 140 movable Pods, two
// of them with required node affinity NotIn, one with a host port, and one
// mounting an Azure Files RWX volume whose bound PV names a different
// StorageClass than its claim. Every name and quantity is synthetic.
func syntheticAKSUserPool() storageFixtureCluster {
	var c storageFixtureCluster
	var nodes []string
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("aks-user-%02d", i)
		info, node := storageFixtureNode(name, "user", "Standard_D48as_v5", fmt.Sprintf("region-1-%d", i%3+1), 0, 0, 110)
		setNodeAllocatable(&info, &node, 47420, aksUserPoolAllocatableMemoryKi[i])
		node.Labels["kubernetes.azure.com/mode"] = "user"
		if i == 4 {
			node.Labels["workload-tier"] = "batch"
		}
		c.infos, c.nodes, nodes = append(c.infos, info), append(c.nodes, node), append(nodes, name)
	}

	daemonSets := []string{"kube-proxy", "azure-cns", "azure-ip-masq-agent", "cloud-node-manager", "csi-azuredisk-node", "csi-azurefile-node",
		"ama-logs", "ama-metrics-node", "konnectivity-agent-node", "node-exporter", "fluent-bit", "secrets-store-csi"}
	for _, ds := range daemonSets {
		for _, node := range nodes {
			pod := controllerDaemonSetPod(ds, node, 25)
			if ds == "node-exporter" {
				pod.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 9100, HostPort: 9100, Protocol: corev1.ProtocolTCP}}
			}
			c.pods = append(c.pods, pod)
		}
	}

	namespaces := []string{"orders", "billing", "catalog", "search", "portal"}
	for i := 0; i < 140; i++ {
		namespace := namespaces[i%len(namespaces)]
		cpu := int64(900)
		if i < 40 {
			cpu = 2000
		}
		node := nodes[i%4]
		var claims []string
		if i == 0 {
			claims = []string{"shared-assets"}
		}
		pod := storageFixturePod(namespace, fmt.Sprintf("web-%03d", i), node, cpu, 2<<30, claims...)
		switch i {
		case 1, 2:
			pod.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
				RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{{
					MatchExpressions: []corev1.NodeSelectorRequirement{
						{Key: "kubernetes.azure.com/mode", Operator: corev1.NodeSelectorOpNotIn, Values: []string{"system"}},
						{Key: "workload-tier", Operator: corev1.NodeSelectorOpNotIn, Values: []string{"batch"}},
					},
				}}},
			}}
		case 3:
			pod.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 8443, HostPort: 8443, Protocol: corev1.ProtocolTCP}}
		}
		c.pods = append(c.pods, pod)
	}

	claim, volume := storageFixtureAzureFile("orders", "shared-assets", "pv-shared-assets", "azurefile")
	defaultClass := "default"
	claim.Spec.StorageClassName = &defaultClass
	claim.Annotations = map[string]string{"pv.kubernetes.io/bind-completed": "yes"}
	c.claims, c.volumes = append(c.claims, claim), append(c.volumes, volume)
	return c
}

func TestSyntheticAKSUserPoolReachesCandidateEvaluation(t *testing.T) {
	c := syntheticAKSUserPool()
	if len(c.pods) != 200 {
		t.Fatalf("fixture has %d Pods, want 140 movable and 60 DaemonSet", len(c.pods))
	}
	summary, recommendations := c.run()
	recommendation := storageFixtureRecommendation(recommendations, "user")

	if recommendation.Classification == NodeOptimizationClassificationInsufficientEvidence || recommendation.EvaluatedCandidateCount == 0 {
		t.Fatalf("classification = %q, evaluated = %d, constraints = %#v, want candidate evaluation", recommendation.Classification, recommendation.EvaluatedCandidateCount, recommendation.Constraints)
	}
	// The fixture leaves about 18 cores of N-1 headroom; the engine finds a
	// complete assignment. This pins the outcome, it does not force it.
	if recommendation.Classification != NodeOptimizationClassificationFeasible || recommendation.PodsAssigned != 140 {
		t.Fatalf("classification = %q, assigned = %d, blockers = %#v, want feasible with 140 Pods", recommendation.Classification, recommendation.PodsAssigned, recommendation.Blockers)
	}
	for _, check := range []NodeOptimizationVerifiedCheck{NodeOptimizationCheckRequiredNodeAffinity, NodeOptimizationCheckHostPorts, NodeOptimizationCheckPersistentVolume} {
		if !containsCheck(recommendation.VerifiedChecks, check) {
			t.Fatalf("verified checks = %v, want %s", recommendation.VerifiedChecks, check)
		}
	}
	if len(recommendation.ConfigurationWarnings) != 1 {
		t.Fatalf("configuration warnings = %v, want the StorageClass mismatch", recommendation.ConfigurationWarnings)
	}

	destinations := make(map[string]string)
	for _, placement := range summary.Scenarios[0].Simulation.Placements {
		destinations[placement.Namespace+"/"+placement.PodName] = placement.NodeName
	}
	for _, pod := range []string{"billing/web-001", "catalog/web-002"} {
		if destinations[pod] == "aks-user-04" || destinations[pod] == "" {
			t.Fatalf("%s placed on %q, want a node outside workload-tier=batch", pod, destinations[pod])
		}
	}
	if destinations["search/web-003"] == "" || destinations["search/web-003"] == recommendation.CandidateRemovedNode {
		t.Fatalf("host-port Pod destination = %q, want a retained node", destinations["search/web-003"])
	}
}

// The user pool's nodes differ by 8 KiB of allocatable memory. Each retained
// node keeps its own value, so the selected candidate's usable memory is the
// exact sum of the other four nodes, less the DaemonSet Pods on each.
func TestSyntheticAKSUserPoolUsesEachNodesAllocatable(t *testing.T) {
	summary, recommendations := syntheticAKSUserPool().run()
	recommendation := storageFixtureRecommendation(recommendations, "user")
	if len(summary.Scenarios) != 1 || recommendation.EvaluatedCandidateCount == 0 {
		t.Fatalf("scenarios = %d, evaluated = %d, warnings = %v, want the pool simulated", len(summary.Scenarios), recommendation.EvaluatedCandidateCount, summary.Warnings)
	}
	scenario := summary.Scenarios[0]
	const daemonMemory = 12 * 64 << 20
	var want int64
	for i, memoryKi := range aksUserPoolAllocatableMemoryKi {
		if fmt.Sprintf("aks-user-%02d", i) != scenario.RemovedNodeName {
			want += memoryKi<<10 - daemonMemory
		}
	}
	if got := scenario.Simulation.CandidateMemoryCapacityBytes; got != want {
		t.Fatalf("retained memory = %d bytes, want %d from each node's own allocatable", got, want)
	}
	if got := scenario.Simulation.CandidateCPUCapacityMilli; got != 4*(47420-12*25) {
		t.Fatalf("retained CPU = %dm, want %dm", got, 4*(47420-12*25))
	}
	allocatable := recommendation.NodeAllocatable
	if !allocatable.Varies() || allocatable.MemoryBytes.Min != 195444636<<10 || allocatable.MemoryBytes.Max != 195444644<<10 ||
		allocatable.CPUMilli.Min != 47420 || allocatable.CPUMilli.Max != 47420 || allocatable.Pods.Min != 110 || allocatable.Pods.Max != 110 {
		t.Fatalf("node allocatable = %+v, want memory 195444636Ki-195444644Ki and uniform CPU and Pods", allocatable)
	}
}
