package analyzer

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// These tests pin inter-Pod semantics that the per-attempt index must keep:
// in particular, a resident's required anti-affinity applies to an incoming
// Pod that has no inter-Pod rules of its own.

type interPodTestCluster struct {
	infos []models.NodeInfo
	nodes []corev1.Node
}

func (cluster *interPodTestCluster) add(name, pool, hostname, zone string) {
	info, node := topologySpreadTestNode(name, pool, hostname, zone, "centralus")
	cluster.infos = append(cluster.infos, info)
	cluster.nodes = append(cluster.nodes, node)
}

func (cluster *interPodTestCluster) run(t *testing.T, pods []corev1.Pod) (NodeOptimizationSnapshotSummary, []NodeOptimizationRecommendation) {
	t.Helper()
	return runOptimizationPipeline(cluster.infos, cluster.nodes, pods, newNodeOptimizationWorkBudget(nodeOptimizationDefaultWorkLimit))
}

func interPodWebPod(name, nodeName, cpu string) corev1.Pod {
	pod := optimizationTestPod("apps", name, nodeName, corev1.PodRunning, cpu, "256Mi")
	pod.Labels = map[string]string{"app": "web"}
	return pod
}

func interPodGuardPod(namespace, name, nodeName, topologyKey string) corev1.Pod {
	pod := optimizationTestPod(namespace, name, nodeName, corev1.PodRunning, "100m", "64Mi")
	pod.Labels = map[string]string{"app": "guard"}
	pod.Spec.Affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
			TopologyKey:   topologyKey,
			Namespaces:    []string{"apps"},
			LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		}},
	}}
	return pod
}

func recommendationForPool(t *testing.T, recommendations []NodeOptimizationRecommendation, pool string) NodeOptimizationRecommendation {
	t.Helper()
	for _, recommendation := range recommendations {
		if recommendation.PoolKey.PoolName == pool {
			return recommendation
		}
	}
	t.Fatalf("no recommendation for pool %s in %#v", pool, recommendations)
	return NodeOptimizationRecommendation{}
}

func scenarioForPool(t *testing.T, summary NodeOptimizationSnapshotSummary, pool string) NodeOptimizationScenario {
	t.Helper()
	for _, scenario := range summary.Scenarios {
		if scenario.PoolKey.PoolName == pool {
			return scenario
		}
	}
	t.Fatalf("no scenario for pool %s in %#v", pool, summary.Scenarios)
	return NodeOptimizationScenario{}
}

func placementNodes(scenario NodeOptimizationScenario) map[string]string {
	nodes := make(map[string]string, len(scenario.Simulation.Placements))
	for _, placement := range scenario.Simulation.Placements {
		nodes[placement.PodName] = placement.NodeName
	}
	return nodes
}

func zonedUserPool() *interPodTestCluster {
	cluster := &interPodTestCluster{}
	cluster.add("node-0", "userpool", "worker-0", "zone-a")
	cluster.add("node-1", "userpool", "worker-1", "zone-a")
	cluster.add("node-2", "userpool", "worker-2", "zone-b")
	return cluster
}

func TestNodeOptimizationNoInterPodRulesPasses(t *testing.T) {
	cluster := zonedUserPool()
	pods := []corev1.Pod{
		interPodWebPod("web-0", "node-0", "500m"),
		interPodWebPod("web-1", "node-1", "500m"),
		interPodWebPod("web-2", "node-2", "500m"),
	}
	summary, recommendations := cluster.run(t, pods)
	if got := recommendationForPool(t, recommendations, "userpool"); got.Status != NodeOptimizationRecommendationSimulationPassed {
		t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
	}
	scenario := scenarioForPool(t, summary, "userpool")
	if scenario.Work.CandidatesEvaluated != 1 || scenario.Work.BudgetExceeded || scenario.Work.WorkUnits <= 0 {
		t.Fatalf("work = %#v, want one completed candidate with recorded work", scenario.Work)
	}
}

func TestNodeOptimizationResidentOnlyAntiAffinity(t *testing.T) {
	t.Run("cross-pool resident restricts placement to other zones", func(t *testing.T) {
		// After node-0 is removed, best fit's tie-break prefers node-1, the
		// zone-b node the resident's anti-affinity forbids.
		cluster := &interPodTestCluster{}
		cluster.add("node-0", "userpool", "worker-0", "zone-a")
		cluster.add("node-1", "userpool", "worker-1", "zone-b")
		cluster.add("node-2", "userpool", "worker-2", "zone-a")
		cluster.add("node-s", "systempool", "worker-s", "zone-b")
		pods := []corev1.Pod{
			interPodWebPod("web-0", "node-0", "500m"),
			interPodWebPod("web-1", "node-1", "500m"),
			interPodGuardPod("infra", "guard", "node-s", corev1.LabelTopologyZone),
		}
		summary, recommendations := cluster.run(t, pods)
		if got := recommendationForPool(t, recommendations, "userpool"); got.Status != NodeOptimizationRecommendationSimulationPassed {
			t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
		}
		for pod, node := range placementNodes(scenarioForPool(t, summary, "userpool")) {
			if node == "node-1" {
				t.Fatalf("pod %s placed on zone-b node %s despite resident anti-affinity", pod, node)
			}
		}
	})

	// The greedy failure is reported, but it is not a proof (REL-1A F-03).
	t.Run("cross-pool resident rejection without zone capacity is inconclusive", func(t *testing.T) {
		cluster := zonedUserPool()
		cluster.add("node-s", "systempool", "worker-s", "zone-b")
		pods := []corev1.Pod{interPodGuardPod("infra", "guard", "node-s", corev1.LabelTopologyZone)}
		for i, node := range []string{"node-0", "node-0", "node-1", "node-1", "node-2"} {
			pods = append(pods, interPodWebPod("web-"+string(rune('a'+i)), node, "1500m"))
		}
		_, recommendations := cluster.run(t, pods)
		got := recommendationForPool(t, recommendations, "userpool")
		if got.Status != NodeOptimizationRecommendationPartial {
			t.Fatalf("status = %s, blockers %#v; want PARTIAL", got.Status, got.Blockers)
		}
		if len(got.Blockers) == 0 || got.Blockers[0].Code != "required_pod_anti_affinity_conflict" ||
			!strings.Contains(got.Blockers[0].Message, "resident pod infra/guard required anti-affinity rejects") {
			t.Fatalf("blockers = %#v, want the resident's anti-affinity rejection", got.Blockers)
		}
	})

	t.Run("fixed DaemonSet resident in the same pool", func(t *testing.T) {
		cluster := zonedUserPool()
		pods := []corev1.Pod{
			interPodWebPod("web-0", "node-0", "500m"),
			interPodWebPod("web-1", "node-1", "500m"),
		}
		for _, node := range []string{"node-0", "node-1", "node-2"} {
			pods = append(pods, optimizationTestDaemonSetPod("kube-system", "agent-"+node, node, "100m", "64Mi"))
		}
		// Only the agent on node-1, best fit's preferred bin once node-0 is
		// removed, rejects web Pods on its hostname.
		guard := interPodGuardPod("kube-system", "agent-node-1", "node-1", corev1.LabelHostname)
		pods[len(pods)-2].Spec.Affinity = guard.Spec.Affinity
		summary, recommendations := cluster.run(t, pods)
		if got := recommendationForPool(t, recommendations, "userpool"); got.Status != NodeOptimizationRecommendationSimulationPassed {
			t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
		}
		for pod, node := range placementNodes(scenarioForPool(t, summary, "userpool")) {
			if node == "node-1" {
				t.Fatalf("pod %s placed on node-1 despite the DaemonSet resident's anti-affinity", pod)
			}
		}
	})

	t.Run("resident term without usable topology evidence is not skipped", func(t *testing.T) {
		cluster := &interPodTestCluster{}
		// Every removal leaves two pool nodes with the same hostname label, so
		// the resident's hostname term has no usable evidence for any candidate.
		cluster.add("node-0", "userpool", "worker-shared", "zone-a")
		cluster.add("node-1", "userpool", "worker-shared", "zone-a")
		cluster.add("node-2", "userpool", "worker-shared", "zone-a")
		cluster.add("node-s", "systempool", "worker-s", "zone-b")
		pods := []corev1.Pod{
			interPodWebPod("web-0", "node-0", "500m"),
			interPodGuardPod("infra", "guard", "node-s", corev1.LabelHostname),
		}
		_, recommendations := cluster.run(t, pods)
		got := recommendationForPool(t, recommendations, "userpool")
		if got.Status != NodeOptimizationRecommendationPartial || len(got.Blockers) == 0 ||
			!strings.Contains(got.Blockers[0].Message, "required pod anti-affinity on resident pod infra/guard cannot use") {
			t.Fatalf("recommendation = %s %#v, want PARTIAL for unusable resident topology evidence", got.Status, got.Blockers)
		}
	})
}

func TestNodeOptimizationPlacedPodRejectsLaterPod(t *testing.T) {
	cluster := &interPodTestCluster{}
	cluster.add("node-0", "userpool", "worker-0", "zone-a")
	cluster.add("node-1", "userpool", "worker-1", "zone-a")
	cluster.add("node-2", "userpool", "worker-2", "zone-a")
	// x is placed first (name order breaks the size tie). Best fit would put y
	// next to x; x's required anti-affinity must send y elsewhere even though
	// y has no inter-Pod rules.
	x := optimizationTestPod("apps", "x", "node-0", corev1.PodRunning, "500m", "256Mi")
	x.Labels = map[string]string{"app": "x"}
	x.Spec.Affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
			TopologyKey:   corev1.LabelHostname,
			LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "y"}},
		}},
	}}
	y := optimizationTestPod("apps", "y", "node-1", corev1.PodRunning, "500m", "256Mi")
	y.Labels = map[string]string{"app": "y"}

	summary, recommendations := cluster.run(t, []corev1.Pod{x, y})
	if got := recommendationForPool(t, recommendations, "userpool"); got.Status != NodeOptimizationRecommendationSimulationPassed {
		t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
	}
	nodes := placementNodes(scenarioForPool(t, summary, "userpool"))
	if nodes["x"] == "" || nodes["x"] == nodes["y"] {
		t.Fatalf("placements = %v, want x and y on different hostnames", nodes)
	}
}

func TestNodeOptimizationIncomingInterPodRules(t *testing.T) {
	t.Run("required anti-affinity replicas that cannot share hostnames are inconclusive", func(t *testing.T) {
		cluster := zonedUserPool()
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
		pods := []corev1.Pod{
			requiredAntiAffinityTestPod("apps", "web-0", "node-0", corev1.LabelHostname, selector, nil),
			requiredAntiAffinityTestPod("apps", "web-1", "node-1", corev1.LabelHostname, selector, nil),
			requiredAntiAffinityTestPod("apps", "web-2", "node-2", corev1.LabelHostname, selector, nil),
		}
		_, recommendations := cluster.run(t, pods)
		got := recommendationForPool(t, recommendations, "userpool")
		if got.Status != NodeOptimizationRecommendationPartial || got.Blockers[0].Code != "required_pod_anti_affinity_conflict" {
			t.Fatalf("recommendation = %s %#v, want PARTIAL with the anti-affinity diagnostic", got.Status, got.Blockers)
		}
	})

	t.Run("required affinity follows a resident in another pool", func(t *testing.T) {
		cluster := zonedUserPool()
		cluster.add("node-s", "systempool", "worker-s", "zone-b")
		database := optimizationTestPod("apps", "database", "node-s", corev1.PodRunning, "100m", "64Mi")
		database.Labels = map[string]string{"app": "database"}
		selector := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "database"}}
		pods := []corev1.Pod{
			database,
			requiredAffinityTestPod("apps", "client-0", "node-0", corev1.LabelTopologyZone, selector, nil),
			requiredAffinityTestPod("apps", "client-1", "node-1", corev1.LabelTopologyZone, selector, nil),
		}
		summary, recommendations := cluster.run(t, pods)
		got := recommendationForPool(t, recommendations, "userpool")
		if got.Status != NodeOptimizationRecommendationSimulationPassed {
			t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
		}
		for pod, node := range placementNodes(scenarioForPool(t, summary, "userpool")) {
			if node != "node-2" {
				t.Fatalf("pod %s placed on %s, want the zone-b node beside the database", pod, node)
			}
		}
	})
}

func TestNodeOptimizationTopologySpreadPlacement(t *testing.T) {
	cluster := &interPodTestCluster{}
	for _, name := range []string{"node-0", "node-1", "node-2"} {
		cluster.add(name, "userpool", name, "zone-a")
	}
	pods := []corev1.Pod{
		topologySpreadTestPod("apps", "spread-0", "node-0", corev1.LabelHostname, 1),
		topologySpreadTestPod("apps", "spread-1", "node-1", corev1.LabelHostname, 1),
		topologySpreadTestPod("apps", "spread-2", "node-2", corev1.LabelHostname, 1),
	}
	summary, recommendations := cluster.run(t, pods)
	if got := recommendationForPool(t, recommendations, "userpool"); got.Status != NodeOptimizationRecommendationSimulationPassed {
		t.Fatalf("status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
	}
	counts := map[string]int{}
	for _, node := range placementNodes(scenarioForPool(t, summary, "userpool")) {
		counts[node]++
	}
	if len(counts) != 2 {
		t.Fatalf("spread placements = %v, want both retained hostnames used (maxSkew 1)", counts)
	}
}

func TestNodeOptimizationMultiplePoolsShareOnePass(t *testing.T) {
	cluster := &interPodTestCluster{}
	for i, pool := range []string{"pool-a", "pool-a", "pool-b", "pool-b", "pool-b"} {
		name := pool + "-" + string(rune('0'+i))
		cluster.add(name, pool, name, "zone-a")
	}
	pods := []corev1.Pod{
		interPodWebPod("a-0", "pool-a-0", "500m"),
		interPodWebPod("a-1", "pool-a-1", "3800m"),
		interPodWebPod("b-0", "pool-b-2", "500m"),
		interPodWebPod("b-1", "pool-b-3", "500m"),
	}
	summary, recommendations := cluster.run(t, pods)
	if got := recommendationForPool(t, recommendations, "pool-a"); got.Status != NodeOptimizationRecommendationBlocked {
		t.Fatalf("pool-a status = %s, want BLOCKED (4300m on one 4-CPU node)", got.Status)
	}
	if got := recommendationForPool(t, recommendations, "pool-b"); got.Status != NodeOptimizationRecommendationSimulationPassed {
		t.Fatalf("pool-b status = %s, blockers %#v; want SIMULATION_PASSED", got.Status, got.Blockers)
	}
	var used int64
	for _, scenario := range summary.Scenarios {
		used += scenario.Work.WorkUnits
	}
	if used != summary.SimulationBudget.WorkUsed || summary.SimulationBudget.WorkLimit != nodeOptimizationDefaultWorkLimit {
		t.Fatalf("pass budget %#v does not account for per-pool work %d", summary.SimulationBudget, used)
	}
}
