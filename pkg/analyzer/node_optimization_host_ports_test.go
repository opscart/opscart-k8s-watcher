package analyzer

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func hostPortTestPod(name, nodeName string, ports ...corev1.ContainerPort) corev1.Pod {
	pod := optimizationTestPod("apps", name, nodeName, corev1.PodRunning, "100m", "100Mi")
	pod.Spec.Containers[0].Ports = ports
	return pod
}

func hostPort(port int32, protocol corev1.Protocol, ip string) corev1.ContainerPort {
	return corev1.ContainerPort{ContainerPort: port, HostPort: port, Protocol: protocol, HostIP: ip}
}

func compiledHostPort(t *testing.T, declared corev1.ContainerPort) nodeOptimizationHostPort {
	t.Helper()
	port, reason := normalizedHostPort(declared)
	if reason != "" {
		t.Fatalf("normalizedHostPort(%#v): %s", declared, reason)
	}
	return port
}

func TestHostPortConflictsFollowSchedulerSemantics(t *testing.T) {
	tests := []struct {
		name string
		a, b corev1.ContainerPort
		want bool
	}{
		{"same port and protocol on the wildcard", hostPort(80, "", ""), hostPort(80, corev1.ProtocolTCP, "0.0.0.0"), true},
		{"different protocols", hostPort(53, corev1.ProtocolTCP, ""), hostPort(53, corev1.ProtocolUDP, ""), false},
		{"different ports", hostPort(80, "", ""), hostPort(81, "", ""), false},
		{"wildcard and a specific address", hostPort(80, "", ""), hostPort(80, "", "10.0.0.5"), true},
		{"specific address and the wildcard", hostPort(80, "", "10.0.0.5"), hostPort(80, "", ""), true},
		{"the same specific address", hostPort(80, "", "10.0.0.5"), hostPort(80, "", "10.0.0.5"), true},
		{"different specific addresses", hostPort(80, "", "10.0.0.5"), hostPort(80, "", "10.0.0.6"), false},
		{"IPv6 address and the IPv4 wildcard", hostPort(80, "", "fd00::5"), hostPort(80, "", ""), true},
		{"SCTP and TCP", hostPort(9000, corev1.ProtocolSCTP, ""), hostPort(9000, corev1.ProtocolTCP, ""), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := compiledHostPort(t, tt.a), compiledHostPort(t, tt.b)
			if got := a.conflicts(b); got != tt.want {
				t.Fatalf("%v conflicts %v = %v, want %v", a, b, got, tt.want)
			}
			if got := b.conflicts(a); got != tt.want {
				t.Fatalf("conflict is not symmetric for %v and %v", a, b)
			}
		})
	}
}

func TestHostPortsIgnoreOrdinaryContainerPorts(t *testing.T) {
	pod := hostPortTestPod("api", "node-0", corev1.ContainerPort{ContainerPort: 8080})
	if podDeclaresHostPorts(pod) {
		t.Fatal("a containerPort without hostPort must not reserve a host port")
	}
	pod.Spec.Containers[0].Ports = append(pod.Spec.Containers[0].Ports, hostPort(9090, "", ""), hostPort(9090, corev1.ProtocolTCP, "0.0.0.0"))
	ports, reason := nodeOptimizationPodHostPorts(pod)
	if reason != "" || len(ports) != 1 || ports[0] != (nodeOptimizationHostPort{ip: "0.0.0.0", protocol: corev1.ProtocolTCP, port: 9090}) {
		t.Fatalf("ports = %#v, reason = %q, want one normalized 9090/TCP wildcard reservation", ports, reason)
	}
}

func TestHostPortsFailClosedOnAmbiguousConfigurations(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*corev1.Pod)
		want      string
	}{
		{"init container", func(pod *corev1.Pod) {
			pod.Spec.InitContainers = []corev1.Container{{Name: "init", Ports: []corev1.ContainerPort{hostPort(80, "", "")}}}
		}, "init containers"},
		{"restartable sidecar init container", func(pod *corev1.Pod) {
			always := corev1.ContainerRestartPolicyAlways
			pod.Spec.InitContainers = []corev1.Container{{Name: "proxy", RestartPolicy: &always, Ports: []corev1.ContainerPort{hostPort(15001, "", "")}}}
		}, "init containers"},
		{"IPv6 unspecified address", func(pod *corev1.Pod) { pod.Spec.Containers[0].Ports = []corev1.ContainerPort{hostPort(80, "", "::")} }, "IPv6 unspecified"},
		{"non-canonical address", func(pod *corev1.Pod) {
			pod.Spec.Containers[0].Ports = []corev1.ContainerPort{hostPort(80, "", "010.0.0.1")}
		}, "canonical IP"},
		{"not an address", func(pod *corev1.Pod) {
			pod.Spec.Containers[0].Ports = []corev1.ContainerPort{hostPort(80, "", "localhost")}
		}, "canonical IP"},
		{"unknown protocol", func(pod *corev1.Pod) { pod.Spec.Containers[0].Ports = []corev1.ContainerPort{hostPort(80, "HTTP", "")} }, "protocol"},
		{"port out of range", func(pod *corev1.Pod) {
			pod.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: 80, HostPort: 70000}}
		}, "outside 1-65535"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := hostPortTestPod("api", "node-0")
			tt.configure(&pod)
			if reason := unsupportedPodSchedulingConstraintReason(pod, true); !strings.Contains(reason, tt.want) {
				t.Fatalf("reason = %q, want %q", reason, tt.want)
			}
		})
	}
}

// hostPortSimulation places Pods with compiled reservations on named bins.
func hostPortSimulation(t *testing.T, nodes []string, pods ...[]corev1.ContainerPort) NodeOptimizationResult {
	t.Helper()
	input := NodeOptimizationInput{
		CurrentNodes: len(nodes) + 1, CandidateNodes: len(nodes), CandidateNodeNames: nodes,
		NodeCPUCapacityMilli: 4000, NodeMemoryCapacityBytes: 8 << 30, NodePodCapacity: 110,
	}
	for i, declared := range pods {
		pod := NodeOptimizationPodInput{Namespace: "apps", Name: string(rune('a' + i)), CPURequestMilli: 100, MemoryRequestBytes: 100 << 20}
		for _, port := range declared {
			pod.hostPorts = append(pod.hostPorts, compiledHostPort(t, port))
		}
		input.Pods = append(input.Pods, pod)
	}
	return SimulateSameShapeNodeCount(input)
}

func TestHostPortPlacementBetweenRelocatedPods(t *testing.T) {
	wildcard80 := []corev1.ContainerPort{hostPort(80, "", "")}

	t.Run("same port spreads across nodes", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1", "node-2"}, wildcard80, wildcard80)
		if !result.PlacementFound || result.Placements[0].NodeName == result.Placements[1].NodeName {
			t.Fatalf("result = %#v, want the two Pods on different nodes", result)
		}
	})
	t.Run("same port on one node stays inconclusive", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1"}, wildcard80, wildcard80)
		if result.Status != NodeOptimizationPlacementNotFound || nodeOptimizationResultIsProof(result) {
			t.Fatalf("status = %q, want placement_not_found without proof", result.Status)
		}
		if len(result.Blockers) != 1 || result.Blockers[0].Reason != "host_port_conflict" || !strings.Contains(result.Blockers[0].Message, "80/TCP on 0.0.0.0") {
			t.Fatalf("blockers = %#v, want one host_port_conflict", result.Blockers)
		}
	})
	t.Run("different protocols share a node", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1"}, []corev1.ContainerPort{hostPort(53, corev1.ProtocolTCP, "")}, []corev1.ContainerPort{hostPort(53, corev1.ProtocolUDP, "")})
		if !result.PlacementFound {
			t.Fatalf("result = %#v, want a fit", result)
		}
	})
	t.Run("different specific addresses share a node", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1"}, []corev1.ContainerPort{hostPort(80, "", "10.0.0.5")}, []corev1.ContainerPort{hostPort(80, "", "10.0.0.6")})
		if !result.PlacementFound {
			t.Fatalf("result = %#v, want a fit", result)
		}
	})
	t.Run("specific address and wildcard cannot share a node", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1"}, []corev1.ContainerPort{hostPort(80, "", "10.0.0.5")}, wildcard80)
		if result.PlacementFound || result.Status != NodeOptimizationPlacementNotFound {
			t.Fatalf("result = %#v, want placement_not_found", result)
		}
	})
	t.Run("Pods without host ports are unaffected", func(t *testing.T) {
		result := hostPortSimulation(t, []string{"node-1"}, wildcard80, nil, nil)
		if !result.PlacementFound || result.PlacedPodCount != 3 {
			t.Fatalf("result = %#v, want all three placed", result)
		}
	})
}

func hostPortStaticPod(name, nodeName string, ports ...corev1.ContainerPort) corev1.Pod {
	pod := staticTestPod(name, nodeName, 100)
	pod.Spec.Containers[0].Ports = ports
	return pod
}

func TestHostPortFixedResidentsRestrictDestinations(t *testing.T) {
	t.Run("alternative eligible destination", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(3)
		pods := []corev1.Pod{
			hostPortTestPod("api", "node-0", hostPort(8080, "", "")),
			hostPortStaticPod("proxy", "node-1", hostPort(8080, corev1.ProtocolTCP, "")),
		}
		summary := buildOptimizationScenarios(nodeInfos, pods)
		if len(summary.Scenarios) != 1 {
			t.Fatalf("summary = %#v, want one scenario", summary)
		}
		scenario := summary.Scenarios[0]
		if scenario.RemovedNodeName != "node-0" || scenario.Simulation.Placements[0].NodeName != "node-2" {
			t.Fatalf("removed = %s, placements = %#v, want api moved to node-2", scenario.RemovedNodeName, scenario.Simulation.Placements)
		}
		recommendations := BuildNodeOptimizationRecommendations(summary, pods)
		if recommendations[0].Classification != NodeOptimizationClassificationFeasible || !containsCheck(recommendations[0].VerifiedChecks, NodeOptimizationCheckHostPorts) {
			t.Fatalf("recommendation = %#v, want feasible with the host-port check passed", recommendations[0])
		}
	})

	t.Run("every retained node conflicts", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(2)
		pods := []corev1.Pod{
			hostPortTestPod("api", "node-0", hostPort(8080, "", "")),
			hostPortStaticPod("proxy", "node-1", hostPort(8080, "", "10.0.0.9")),
		}
		scenario := buildOptimizationScenarios(nodeInfos, pods).Scenarios[0]
		outcomes := scenario.CandidateOutcomes
		// node-0's Pod must move and the static Pod on node-1 never moves: a
		// valid proof for that candidate. Removing node-1 removes the resident.
		if outcomes[0].Classification != NodeOptimizationClassificationBlocked || outcomes[0].RawReason != "no_eligible_candidate_nodes" {
			t.Fatalf("outcomes = %#v, want node-0 blocked by eligibility proof", outcomes)
		}
		if scenario.RemovedNodeName != "node-1" || !scenario.Simulation.PlacementFound {
			t.Fatalf("scenario = %#v, want node-1 removal feasible", scenario)
		}
	})

	t.Run("DaemonSet residents on every node", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(2)
		pods := []corev1.Pod{hostPortTestPod("api", "node-0", hostPort(9100, "", ""))}
		for _, node := range []string{"node-0", "node-1"} {
			exporter := controllerDaemonSetPod("node-exporter", node, 50)
			exporter.Spec.Containers[0].Ports = []corev1.ContainerPort{hostPort(9100, "", "")}
			pods = append(pods, exporter)
		}
		scenario := buildOptimizationScenarios(nodeInfos, pods).Scenarios[0]
		recommendation := BuildNodeOptimizationRecommendations(NodeOptimizationSnapshotSummary{Scenarios: []NodeOptimizationScenario{scenario}}, pods)[0]
		// Removing node-0 is proven infeasible: the Pod must move and node-1
		// keeps its exporter. Removing node-1 leaves the Pod on its own node,
		// where it may stay, so that candidate has no proof and the pool is
		// inconclusive rather than blocked.
		outcomes := scenario.CandidateOutcomes
		if outcomes[0].Classification != NodeOptimizationClassificationBlocked || outcomes[1].Classification != NodeOptimizationClassificationInconclusive {
			t.Fatalf("outcomes = %#v, want node-0 blocked and node-1 inconclusive", outcomes)
		}
		if recommendation.Classification != NodeOptimizationClassificationInconclusive {
			t.Fatalf("classification = %q, want inconclusive", recommendation.Classification)
		}
	})

	t.Run("unsupported resident ports", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(2)
		pods := []corev1.Pod{
			hostPortTestPod("api", "node-0", hostPort(8080, "", "")),
			hostPortStaticPod("proxy", "node-1", hostPort(8080, "", "::")),
		}
		summary := buildOptimizationScenarios(nodeInfos, pods)
		if len(summary.Scenarios) != 0 || len(summary.PoolEvidence) != 1 {
			t.Fatalf("summary = %#v, want the pool skipped", summary)
		}
		groups := summary.PoolEvidence[0].Constraints.Groups
		if len(groups) != 1 || groups[0].Code != "host_port_resident_unsupported" {
			t.Fatalf("groups = %#v, want host_port_resident_unsupported", groups)
		}
	})

	t.Run("unsupported resident ports are irrelevant without movable host ports", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(2)
		pods := []corev1.Pod{
			hostPortTestPod("api", "node-0", corev1.ContainerPort{ContainerPort: 8080}),
			hostPortStaticPod("proxy", "node-1", hostPort(8080, "", "::")),
		}
		summary := buildOptimizationScenarios(nodeInfos, pods)
		if len(summary.Scenarios) != 1 || !summary.Scenarios[0].Simulation.PlacementFound {
			t.Fatalf("summary = %#v, want a feasible scenario", summary)
		}
		if containsCheck(summary.Scenarios[0].VerifiedChecks, NodeOptimizationCheckHostPorts) {
			t.Fatal("host-port check must not apply without movable host-port Pods")
		}
	})
}

func TestHostPortConflictsBetweenNewlyAssignedPods(t *testing.T) {
	t.Run("separate destinations are found", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(3)
		pods := []corev1.Pod{
			hostPortTestPod("ingress-a", "node-0", hostPort(443, "", "")),
			hostPortTestPod("ingress-b", "node-1", hostPort(443, "", "")),
		}
		scenario := buildOptimizationScenarios(nodeInfos, pods).Scenarios[0]
		placements := scenario.Simulation.Placements
		if !scenario.Simulation.PlacementFound || len(placements) != 2 || placements[0].NodeName == placements[1].NodeName {
			t.Fatalf("placements = %#v, want two distinct destinations", placements)
		}
	})

	t.Run("one retained node is inconclusive, never blocked", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(2)
		pods := []corev1.Pod{
			hostPortTestPod("ingress-a", "node-0", hostPort(443, "", "")),
			hostPortTestPod("ingress-b", "node-1", hostPort(443, "", "")),
		}
		summary := buildOptimizationScenarios(nodeInfos, pods)
		recommendation := BuildNodeOptimizationRecommendations(summary, pods)[0]
		if recommendation.Classification != NodeOptimizationClassificationInconclusive || recommendation.ProofKind != "" {
			t.Fatalf("classification = %q, proof = %q, want inconclusive without proof", recommendation.Classification, recommendation.ProofKind)
		}
		if len(recommendation.Blockers) == 0 || recommendation.Blockers[0].Code != "host_port_conflict" {
			t.Fatalf("blockers = %#v, want host_port_conflict", recommendation.Blockers)
		}
	})

	t.Run("deterministic across input order", func(t *testing.T) {
		nodeInfos := optimizationNodeInfos(3)
		pods := []corev1.Pod{
			hostPortTestPod("ingress-a", "node-0", hostPort(443, "", "")),
			hostPortTestPod("ingress-b", "node-1", hostPort(443, "", "10.0.0.2")),
			hostPortTestPod("ingress-c", "node-2", hostPort(443, "", "10.0.0.3")),
		}
		reversed := []corev1.Pod{pods[2], pods[1], pods[0]}
		forward := buildOptimizationScenarios(nodeInfos, pods)
		backward := buildOptimizationScenarios(nodeInfos, reversed)
		if !reflect.DeepEqual(forward.Scenarios[0].Simulation, backward.Scenarios[0].Simulation) {
			t.Fatalf("input order changed the simulation:\n%#v\n%#v", forward.Scenarios[0].Simulation, backward.Scenarios[0].Simulation)
		}
	})
}
