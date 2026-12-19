package analyzer

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func nodeAffinityTestPod(terms ...corev1.NodeSelectorTerm) corev1.Pod {
	pod := optimizationTestPod("apps", "api", "node-0", corev1.PodRunning, "100m", "100Mi")
	pod.Spec.Affinity = &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{NodeSelectorTerms: terms},
	}}
	return pod
}

func nodeAffinityTerm(requirements ...corev1.NodeSelectorRequirement) corev1.NodeSelectorTerm {
	return corev1.NodeSelectorTerm{MatchExpressions: requirements}
}

func notIn(key string, values ...string) corev1.NodeSelectorRequirement {
	return corev1.NodeSelectorRequirement{Key: key, Operator: corev1.NodeSelectorOpNotIn, Values: values}
}

func in(key string, values ...string) corev1.NodeSelectorRequirement {
	return corev1.NodeSelectorRequirement{Key: key, Operator: corev1.NodeSelectorOpIn, Values: values}
}

func TestRequiredNodeAffinityMatchesKubernetesSemantics(t *testing.T) {
	tests := []struct {
		name   string
		terms  []corev1.NodeSelectorTerm
		labels map[string]string
		want   bool
	}{
		{"NotIn excludes a listed value", []corev1.NodeSelectorTerm{nodeAffinityTerm(notIn("tier", "batch", "gpu"))}, map[string]string{"tier": "batch"}, false},
		{"NotIn admits an unlisted value", []corev1.NodeSelectorTerm{nodeAffinityTerm(notIn("tier", "batch"))}, map[string]string{"tier": "web"}, true},
		{"NotIn admits a node without the label", []corev1.NodeSelectorTerm{nodeAffinityTerm(notIn("tier", "batch"))}, map[string]string{"other": "x"}, true},
		{"NotIn admits a node with no labels", []corev1.NodeSelectorTerm{nodeAffinityTerm(notIn("tier", "batch"))}, nil, true},
		{"In rejects a node without the label", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("tier", "web"))}, nil, false},
		{"expressions in a term are ANDed: both hold", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("zone", "z1"), notIn("tier", "batch"))}, map[string]string{"zone": "z1", "tier": "web"}, true},
		{"expressions in a term are ANDed: NotIn fails", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("zone", "z1"), notIn("tier", "batch"))}, map[string]string{"zone": "z1", "tier": "batch"}, false},
		{"expressions in a term are ANDed: In fails", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("zone", "z1"), notIn("tier", "batch"))}, map[string]string{"zone": "z2"}, false},
		{"terms are ORed: second term matches", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("zone", "z1")), nodeAffinityTerm(notIn("tier", "batch"))}, map[string]string{"zone": "z2"}, true},
		{"terms are ORed: no term matches", []corev1.NodeSelectorTerm{nodeAffinityTerm(in("zone", "z1")), nodeAffinityTerm(notIn("tier", "batch"))}, map[string]string{"zone": "z2", "tier": "batch"}, false},
		{"an empty term matches nothing", []corev1.NodeSelectorTerm{{}}, map[string]string{"tier": "web"}, false},
		{"an empty term does not hide a matching one", []corev1.NodeSelectorTerm{{}, nodeAffinityTerm(notIn("tier", "batch"))}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			affinity, reason := compileRequiredNodeAffinity(nodeAffinityTestPod(tt.terms...))
			if reason != "" {
				t.Fatalf("unsupported: %s", reason)
			}
			if got := affinity.matches(tt.labels); got != tt.want {
				t.Fatalf("matches(%v) = %v, want %v", tt.labels, got, tt.want)
			}
		})
	}
}

func TestRequiredNodeAffinityRejectsUnmodeledExpressions(t *testing.T) {
	tests := []struct {
		name string
		term corev1.NodeSelectorTerm
		want string
	}{
		{"DoesNotExist", nodeAffinityTerm(corev1.NodeSelectorRequirement{Key: "tier", Operator: corev1.NodeSelectorOpDoesNotExist}), "operator DoesNotExist"},
		{"Gt", nodeAffinityTerm(corev1.NodeSelectorRequirement{Key: "rank", Operator: corev1.NodeSelectorOpGt, Values: []string{"1"}}), "operator Gt"},
		{"NotIn mixed with an unsupported operator", nodeAffinityTerm(notIn("tier", "batch"), corev1.NodeSelectorRequirement{Key: "rank", Operator: corev1.NodeSelectorOpLt, Values: []string{"9"}}), "operator Lt"},
		{"matchFields", corev1.NodeSelectorTerm{MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpNotIn, Values: []string{"node-1"}}}}, "matchFields"},
		{"NotIn without values", nodeAffinityTerm(notIn("tier")), "expression is invalid"},
		{"NotIn with an invalid label value", nodeAffinityTerm(notIn("tier", "not a label value")), "expression is invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := nodeAffinityTestPod(tt.term)
			if _, reason := compileRequiredNodeAffinity(pod); !strings.Contains(reason, tt.want) {
				t.Fatalf("reason = %q, want %q", reason, tt.want)
			}
			if _, reason := podEligibleNodeNames(pod, nil, true); !strings.Contains(reason, tt.want) {
				t.Fatalf("eligibility reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

// labeledAffinityPool is two Ready nodes: node-0 unlabeled and node-1
// labeled tier=batch.
func labeledAffinityPool() ([]corev1.Node, NodeOptimizationSchedulingEvidence) {
	nodeInfos := optimizationNodeInfos(2)
	nodes := []corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "node-0"}},
		{ObjectMeta: metav1.ObjectMeta{Name: "node-1", Labels: map[string]string{"tier": "batch"}}},
	}
	return nodes, optimizationSchedulingEvidence(nodeInfos, nodes)
}

func TestRequiredNodeAffinityNotInRestrictsDestinations(t *testing.T) {
	_, evidence := labeledAffinityPool()
	pod := nodeAffinityTestPod(nodeAffinityTerm(notIn("tier", "batch")))
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingEvidence(optimizationNodeInfos(2), []corev1.Pod{pod}, evidence)
	if len(summary.Scenarios) != 1 {
		t.Fatalf("scenarios = %d, warnings = %v, want one simulated pool", len(summary.Scenarios), summary.Warnings)
	}
	scenario := summary.Scenarios[0]
	// Removing node-0 leaves only the excluded node-1: a proof, because the
	// Pod runs on node-0 and must move. Removing node-1 keeps node-0.
	outcomes := scenario.CandidateOutcomes
	if len(outcomes) != 2 || outcomes[0].Classification != NodeOptimizationClassificationBlocked || outcomes[0].ProofKind == "" {
		t.Fatalf("outcomes = %#v, want node-0 removal blocked by proof", outcomes)
	}
	if scenario.RemovedNodeName != "node-1" || len(scenario.Simulation.Placements) != 1 || scenario.Simulation.Placements[0].NodeName != "node-0" {
		t.Fatalf("removed = %s, placements = %#v, want node-1 removed and the Pod on node-0", scenario.RemovedNodeName, scenario.Simulation.Placements)
	}
	recommendations := BuildNodeOptimizationRecommendations(summary, []corev1.Pod{pod})
	if recommendations[0].Classification != NodeOptimizationClassificationFeasible {
		t.Fatalf("classification = %q, want feasible", recommendations[0].Classification)
	}
	if !containsCheck(recommendations[0].VerifiedChecks, NodeOptimizationCheckRequiredNodeAffinity) {
		t.Fatalf("verified checks = %v, want required node affinity", recommendations[0].VerifiedChecks)
	}
}

func TestRequiredNodeAffinityMixedConstraintsStayUnsupported(t *testing.T) {
	_, evidence := labeledAffinityPool()
	supported := nodeAffinityTestPod(nodeAffinityTerm(notIn("tier", "batch")))
	unsupported := nodeAffinityTestPod(nodeAffinityTerm(notIn("tier", "batch"), corev1.NodeSelectorRequirement{Key: "gpu", Operator: corev1.NodeSelectorOpDoesNotExist}))
	unsupported.Name = "worker"
	pods := []corev1.Pod{supported, unsupported}
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingEvidence(optimizationNodeInfos(2), pods, evidence)
	if len(summary.Scenarios) != 0 || len(summary.PoolEvidence) != 1 {
		t.Fatalf("summary = %#v, want the pool skipped", summary)
	}
	constraints := summary.PoolEvidence[0].Constraints
	if constraints.AffectedPodCount != 1 || len(constraints.Groups) != 1 || !strings.Contains(constraints.Groups[0].Constraint, "DoesNotExist") {
		t.Fatalf("constraints = %#v, want only the DoesNotExist Pod reported", constraints)
	}
	if examples := constraints.Groups[0].Examples; len(examples) != 1 || examples[0].Pod != "apps/worker" {
		t.Fatalf("examples = %#v, want apps/worker", examples)
	}
}

func TestRequiredNodeAffinityTopologyDomainsMatchEligibility(t *testing.T) {
	pod := topologySpreadTestPod("apps", "api", "node-0", corev1.LabelHostname, 1)
	pod.Spec.Affinity = nodeAffinityTestPod(nodeAffinityTerm(notIn("tier", "batch"))).Spec.Affinity
	nodes := []NodeOptimizationSchedulingNode{
		{Name: "node-0", Labels: map[string]string{corev1.LabelHostname: "node-0"}},
		{Name: "node-1", Labels: map[string]string{corev1.LabelHostname: "node-1", "tier": "batch"}},
		{Name: "node-2", Labels: map[string]string{corev1.LabelHostname: "node-2", "tier": "web"}},
	}
	constraints, reason := buildNodeOptimizationTopologySpreadConstraints(pod, nodes, nil, []corev1.Pod{pod})
	if reason != "" || len(constraints) != 1 {
		t.Fatalf("constraints = %#v, reason = %q", constraints, reason)
	}
	var domains []string
	for _, node := range constraints[0].DomainNodes {
		domains = append(domains, node.Name)
	}
	eligible, _ := podEligibleNodeNames(pod, nodes, true)
	if strings.Join(domains, ",") != "node-0,node-2" || strings.Join(eligible, ",") != "node-0,node-2" {
		t.Fatalf("domains = %v, eligible = %v, want node-0,node-2 for both", domains, eligible)
	}
}

func containsCheck(checks []NodeOptimizationVerifiedCheck, want NodeOptimizationVerifiedCheck) bool {
	for _, check := range checks {
		if check == want {
			return true
		}
	}
	return false
}
