package analyzer

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const proofTestMi = int64(1) << 20

// proofTestNodes builds same-shape nodes n-0.. from (zone, labels) pairs;
// labels is "", "g1", "g2" or "g1,g2", each set to "true".
func proofTestNodes(cpuMilli, memBytes int64, specs ...[2]string) []capacityTestNode {
	nodes := make([]capacityTestNode, 0, len(specs))
	for i, spec := range specs {
		labels := map[string]string{}
		switch spec[1] {
		case "g1", "g2":
			labels[spec[1]] = "true"
		case "g1,g2":
			labels["g1"], labels["g2"] = "true", "true"
		}
		nodes = append(nodes, capacityTestNode{name: fmt.Sprintf("n-%d", i), zone: spec[0], cpuMilli: cpuMilli, memBytes: memBytes, labels: labels})
	}
	return nodes
}

type proofTestPodOpt func(*corev1.Pod)

func proofTestPod(name string, group int, source string, cpuMilli, memBytes int64, opts ...proofTestPodOpt) corev1.Pod {
	pod := capacityTestPod("a", name, source, cpuMilli, memBytes)
	pod.Labels = map[string]string{"app": fmt.Sprintf("g%d", group)}
	for _, opt := range opts {
		opt(&pod)
	}
	return pod
}

func proofSelector(label string) proofTestPodOpt {
	return func(pod *corev1.Pod) { pod.Spec.NodeSelector = map[string]string{label: "true"} }
}

func proofAffinityTerm(key string, group int) corev1.PodAffinityTerm {
	return corev1.PodAffinityTerm{
		TopologyKey:   key,
		LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("g%d", group)}},
	}
}

func proofAffinity(key string, group int) proofTestPodOpt {
	return func(pod *corev1.Pod) {
		pod.Spec.Affinity = &corev1.Affinity{PodAffinity: &corev1.PodAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{proofAffinityTerm(key, group)},
		}}
	}
}

func proofAntiAffinity(key string, group int) proofTestPodOpt {
	return func(pod *corev1.Pod) {
		pod.Spec.Affinity = &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{proofAffinityTerm(key, group)},
		}}
	}
}

func proofSpread(key string, maxSkew int32, group int) proofTestPodOpt {
	return func(pod *corev1.Pod) {
		pod.Spec.TopologySpreadConstraints = append(pod.Spec.TopologySpreadConstraints, corev1.TopologySpreadConstraint{
			MaxSkew: maxSkew, TopologyKey: key, WhenUnsatisfiable: corev1.DoNotSchedule,
			LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("g%d", group)}},
		})
	}
}

// The REL-1A reference solver found these scenarios feasible for at least
// one removal, yet the audited commit reported BLOCKED from a greedy dead end
// (F-03). A greedy failure is not a proof, so none may be BLOCKED now.
func TestNodeOptimizationReferenceCounterexamples(t *testing.T) {
	tests := []struct {
		name  string
		nodes []capacityTestNode
		pods  []corev1.Pod
		code  string
	}{
		{
			// Seed 4000003: p02 is ordered first and finds no affinity match;
			// placing p03 first, then p02 beside it, is valid.
			name:  "CE1 pod affinity ordering",
			nodes: proofTestNodes(1000, 640*proofTestMi, [2]string{"zone-3", "g1"}, [2]string{"zone-3", ""}, [2]string{"zone-2", ""}, [2]string{"zone-3", "g1,g2"}),
			pods: []corev1.Pod{
				proofTestPod("p02", 1, "n-2", 400, 384*proofTestMi, proofAffinity(corev1.LabelHostname, 0)),
				proofTestPod("p03", 0, "n-0", 200, 128*proofTestMi),
			},
			code: "required_pod_affinity_unsatisfied",
		},
		{
			// Seed 3000216: best fit pairs p00 with p02 and strands p01;
			// {p00,p03} | {p01,p02} is valid.
			name:  "CE2 anti-affinity greedy dead end",
			nodes: proofTestNodes(900, 640*proofTestMi, [2]string{"zone-1", "g2"}, [2]string{"zone-2", "g1"}, [2]string{"zone-2", "g1,g2"}),
			pods: []corev1.Pod{
				proofTestPod("p00", 1, "n-1", 400, 256*proofTestMi, proofAntiAffinity(corev1.LabelHostname, 1)),
				proofTestPod("p01", 1, "n-2", 100, 256*proofTestMi, proofAntiAffinity(corev1.LabelHostname, 2)),
				proofTestPod("p02", 0, "n-0", 400, 320*proofTestMi),
				proofTestPod("p03", 2, "n-2", 200, 384*proofTestMi),
			},
			code: "required_pod_anti_affinity_conflict",
		},
		{
			// Seed 6000026: removing n-0 is infeasible, removing n-2 is
			// feasible; the pool must not report n-0's failure as BLOCKED.
			name:  "CE3 blocked candidate hides a feasible one",
			nodes: proofTestNodes(1000, 576*proofTestMi, [2]string{"zone-1", "g1"}, [2]string{"zone-1", ""}, [2]string{"zone-2", ""}, [2]string{"zone-3", "g1"}),
			pods: []corev1.Pod{
				proofTestPod("p00", 0, "n-0", 200, 320*proofTestMi, proofAffinity(corev1.LabelTopologyZone, 1)),
				proofTestPod("p02", 1, "n-3", 200, 320*proofTestMi),
			},
			code: "required_pod_affinity_unsatisfied",
		},
		{
			// Seed 2000245: best-fit decreasing misses a feasible packing.
			name:  "CE4 best-fit decreasing miss",
			nodes: proofTestNodes(800, 768*proofTestMi, [2]string{"zone-2", "g2"}, [2]string{"zone-3", "g2"}, [2]string{"zone-3", "g1"}, [2]string{"zone-2", "g1"}),
			pods: []corev1.Pod{
				proofTestPod("p00", 2, "n-3", 300, 320*proofTestMi, proofSelector("g1")),
				proofTestPod("p01", 0, "n-1", 500, 320*proofTestMi),
				proofTestPod("p02", 1, "n-0", 100, 192*proofTestMi, proofSelector("g1")),
				proofTestPod("p03", 2, "n-2", 500, 128*proofTestMi),
				proofTestPod("p04", 0, "n-0", 400, 320*proofTestMi),
			},
			code: "simulation_inconclusive",
		},
		{
			// Seed 5000091: greedy order violates skew late although every
			// removal is feasible.
			name:  "CE5 topology spread greedy",
			nodes: proofTestNodes(1100, 704*proofTestMi, [2]string{"zone-3", ""}, [2]string{"zone-1", ""}, [2]string{"zone-3", "g1,g2"}, [2]string{"zone-1", "g2"}),
			pods: []corev1.Pod{
				proofTestPod("p00", 2, "n-0", 100, 128*proofTestMi, proofSpread(corev1.LabelHostname, 1, 2)),
				proofTestPod("p01", 0, "n-2", 500, 320*proofTestMi),
				proofTestPod("p02", 1, "n-0", 600, 256*proofTestMi),
				proofTestPod("p03", 0, "n-3", 400, 256*proofTestMi),
				proofTestPod("p04", 1, "n-2", 100, 384*proofTestMi, proofSpread(corev1.LabelTopologyZone, 1, 1)),
				proofTestPod("p05", 2, "n-0", 400, 192*proofTestMi, proofSpread(corev1.LabelTopologyZone, 2, 2)),
			},
			code: "topology_spread_conflict",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, got := runCapacityTestPipeline(t, tt.nodes, tt.pods)
			if got.Status != NodeOptimizationRecommendationPartial || !recommendationHasCode(got, tt.code) {
				t.Fatalf("status = %s blockers %#v, want PARTIAL keeping diagnostic %s", got.Status, got.Blockers, tt.code)
			}
		})
	}
}
