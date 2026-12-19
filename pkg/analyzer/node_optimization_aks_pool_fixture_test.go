package analyzer

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// syntheticAKSUserPool is shaped like the AKS user pool that CAP-01 reported
// as insufficient evidence with no candidate evaluated: five Ready nodes,
// twelve DaemonSets (60 Pods, one with a host port), 140 movable Pods, two
// of them with required node affinity NotIn, one with a host port, and one
// mounting an Azure Files RWX volume whose bound PV names a different
// StorageClass than its claim. Every name and quantity is synthetic.
func syntheticAKSUserPool() storageFixtureCluster {
	var c storageFixtureCluster
	var nodes []string
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("aks-user-%02d", i)
		info, node := storageFixtureNode(name, "user", "Standard_E48s_v5", fmt.Sprintf("region-1-%d", i%3+1), 48, 384, 110)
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
	// The fixture leaves about 20 cores of N-1 headroom; the engine finds a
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
