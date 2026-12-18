package analyzer

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// The oracle below is the inter-Pod check as it was before REL-1B1: it
// rebuilt and sorted a full placement context for every (Pod, candidate node)
// check. It is kept only as a test oracle, so that the per-attempt index must
// return the same allowed/blocked/invalid outcome and the same message,
// including which resident is reported first.

type oracleInterPodPlacementContext struct {
	Incoming      nodeOptimizationTopologyPod
	Residents     []nodeOptimizationTopologyPod
	RetainedNodes []NodeOptimizationSchedulingNode
	NodesByName   map[string]NodeOptimizationSchedulingNode
}

func buildOracleInterPodPlacementContext(
	pod NodeOptimizationPodInput,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
	removedNodeName string,
) (oracleInterPodPlacementContext, string) {
	context := oracleInterPodPlacementContext{}
	state := pod.interPodAffinityState
	if state == nil {
		return context, fmt.Sprintf("pod %s has no compiled inter-Pod affinity state", podDisplayName(pod))
	}

	context.NodesByName = make(map[string]NodeOptimizationSchedulingNode, len(state.Nodes))
	for _, node := range state.Nodes {
		if node.Name == removedNodeName {
			continue
		}
		context.RetainedNodes = append(context.RetainedNodes, node)
		context.NodesByName[node.Name] = node
	}
	if _, ok := context.NodesByName[candidateNodeName]; !ok {
		return context, fmt.Sprintf("candidate node %s is absent from inter-Pod affinity topology evidence", candidateNodeName)
	}

	incomingKey := namespacedKey(pod.Namespace, pod.Name)
	incoming, ok := state.MovablePods[incomingKey]
	if !ok {
		return context, fmt.Sprintf("pod %s is absent from inter-Pod affinity movable-Pod evidence", podDisplayName(pod))
	}
	incoming.NodeName = candidateNodeName
	context.Incoming = incoming

	context.Residents = make([]nodeOptimizationTopologyPod, 0, len(state.FixedPods)+len(placements))
	for _, fixed := range state.FixedPods {
		if fixed.NodeName != removedNodeName {
			context.Residents = append(context.Residents, fixed)
		}
	}
	for _, placement := range placements {
		key := namespacedKey(placement.Namespace, placement.PodName)
		placedPod, found := state.MovablePods[key]
		if !found {
			return context, fmt.Sprintf(
				"placed pod %s/%s is absent from inter-Pod affinity movable-Pod evidence",
				placement.Namespace,
				placement.PodName,
			)
		}
		placedPod.NodeName = placement.NodeName
		context.Residents = append(context.Residents, placedPod)
	}
	sort.Slice(context.Residents, func(i, j int) bool {
		return nodeOptimizationTopologyPodSortKey(context.Residents[i]) < nodeOptimizationTopologyPodSortKey(context.Residents[j])
	})
	return context, ""
}

func oracleRequiredPodAffinityAllowsPlacement(
	pod NodeOptimizationPodInput,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
	removedNodeName string,
) (bool, string, string) {
	if len(pod.requiredAffinityTerms) == 0 {
		return true, "", ""
	}
	if pod.interPodAffinityState == nil {
		return false, "", fmt.Sprintf("pod %s has required affinity without compiled scheduling state", podDisplayName(pod))
	}

	context, contextReason := buildOracleInterPodPlacementContext(pod, candidateNodeName, placements, removedNodeName)
	if contextReason != "" {
		return false, "", contextReason
	}
	for _, term := range pod.requiredAffinityTerms {
		if reason := topologyEvidenceRequirementReason(context.RetainedNodes, term.TopologyRequirement); reason != "" {
			return false, "", fmt.Sprintf(
				"required pod affinity for pod %s cannot use %s: %s",
				podDisplayName(pod),
				term.TopologyKey,
				reason,
			)
		}
	}

	matchingResidents := make([]nodeOptimizationTopologyPod, 0)
	for _, resident := range context.Residents {
		if requiredPodMatchesAllAffinityTerms(pod.requiredAffinityTerms, resident) {
			matchingResidents = append(matchingResidents, resident)
		}
	}
	if len(matchingResidents) == 0 {
		if requiredPodMatchesAllAffinityTerms(pod.requiredAffinityTerms, context.Incoming) {
			// Kubernetes permits the first Pod in a self-affine group only when no
			// resident Pod matches the complete required term set anywhere.
			return true, "", ""
		}
		return false, fmt.Sprintf(
			"pod %s has no resident Pod matching its complete required affinity term set",
			podDisplayName(pod),
		), ""
	}

	for _, term := range pod.requiredAffinityTerms {
		candidateDomain := topologyValueForKey(context.NodesByName[candidateNodeName].Topology, term.TopologyKey)
		termSatisfied := false
		for _, resident := range matchingResidents {
			residentNode, found := context.NodesByName[resident.NodeName]
			if !found {
				return false, "", fmt.Sprintf(
					"matching resident pod %s/%s references node %s outside required affinity evidence",
					resident.Namespace,
					resident.Name,
					resident.NodeName,
				)
			}
			if topologyValueForKey(residentNode.Topology, term.TopologyKey) == candidateDomain {
				termSatisfied = true
				break
			}
		}
		if !termSatisfied {
			return false, fmt.Sprintf(
				"pod %s has no matching resident Pod in %s=%q for a required affinity term",
				podDisplayName(pod),
				term.TopologyKey,
				candidateDomain,
			), ""
		}
	}

	return true, "", ""
}

func oracleRequiredPodAntiAffinityAllowsPlacement(
	pod NodeOptimizationPodInput,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
	removedNodeName string,
) (bool, string, string) {
	if pod.interPodAffinityState == nil {
		if len(pod.requiredAntiAffinityTerms) > 0 {
			return false, "", fmt.Sprintf("pod %s has required anti-affinity without compiled scheduling state", podDisplayName(pod))
		}
		return true, "", ""
	}
	context, contextReason := buildOracleInterPodPlacementContext(pod, candidateNodeName, placements, removedNodeName)
	if contextReason != "" {
		return false, "", contextReason
	}

	for _, term := range pod.requiredAntiAffinityTerms {
		if reason := topologyEvidenceRequirementReason(context.RetainedNodes, term.TopologyRequirement); reason != "" {
			return false, "", fmt.Sprintf(
				"required pod anti-affinity for pod %s cannot use %s: %s",
				podDisplayName(pod),
				term.TopologyKey,
				reason,
			)
		}
	}
	for _, resident := range context.Residents {
		for _, term := range resident.RequiredAntiAffinityTerms {
			if !requiredPodAffinityTermMatchesPod(term, context.Incoming) {
				continue
			}
			if reason := topologyEvidenceRequirementReason(context.RetainedNodes, term.TopologyRequirement); reason != "" {
				return false, "", fmt.Sprintf(
					"required pod anti-affinity on resident pod %s/%s cannot use %s: %s",
					resident.Namespace,
					resident.Name,
					term.TopologyKey,
					reason,
				)
			}
		}
	}

	for _, term := range pod.requiredAntiAffinityTerms {
		candidateDomain := topologyValueForKey(context.NodesByName[candidateNodeName].Topology, term.TopologyKey)
		for _, resident := range context.Residents {
			if !requiredPodAffinityTermMatchesPod(term, resident) {
				continue
			}
			residentNode, found := context.NodesByName[resident.NodeName]
			if !found {
				return false, "", fmt.Sprintf(
					"matching resident pod %s/%s references node %s outside required anti-affinity evidence",
					resident.Namespace,
					resident.Name,
					resident.NodeName,
				)
			}
			if topologyValueForKey(residentNode.Topology, term.TopologyKey) == candidateDomain {
				return false, fmt.Sprintf(
					"pod %s required anti-affinity conflicts with resident pod %s/%s in %s=%q",
					podDisplayName(pod),
					resident.Namespace,
					resident.Name,
					term.TopologyKey,
					candidateDomain,
				), ""
			}
		}
	}

	for _, resident := range context.Residents {
		residentNode, found := context.NodesByName[resident.NodeName]
		if !found {
			return false, "", fmt.Sprintf(
				"resident pod %s/%s references node %s outside required anti-affinity evidence",
				resident.Namespace,
				resident.Name,
				resident.NodeName,
			)
		}
		for _, term := range resident.RequiredAntiAffinityTerms {
			if !requiredPodAffinityTermMatchesPod(term, context.Incoming) {
				continue
			}
			candidateDomain := topologyValueForKey(context.NodesByName[candidateNodeName].Topology, term.TopologyKey)
			if topologyValueForKey(residentNode.Topology, term.TopologyKey) == candidateDomain {
				return false, fmt.Sprintf(
					"resident pod %s/%s required anti-affinity rejects pod %s in %s=%q",
					resident.Namespace,
					resident.Name,
					podDisplayName(pod),
					term.TopologyKey,
					candidateDomain,
				), ""
			}
		}
	}

	return true, "", ""
}

func TestNodeOptimizationInterPodIndexMatchesPerCheckContext(t *testing.T) {
	rng := rand.New(rand.NewSource(20261218))
	cases, checks := 3000, 0
	outcomes := map[string]int{}
	for c := 0; c < cases; c++ {
		state, pods, removed := randomInterPodState(rng)
		allPlacements := randomPlacements(rng, state, pods, removed)
		indexes := nodeOptimizationInterPodIndexes{removedNodeName: removed}
		// Placements only grow within an attempt; growing them between Pods
		// exercises the index's incremental sync.
		visible := 0
		for _, pod := range pods {
			visible = min(len(allPlacements), visible+rng.Intn(2))
			placements := allPlacements[:visible]
			resolved := indexes.forPod(pod)
			for bin, node := range state.Nodes {
				if node.Name == removed {
					continue
				}
				candidate := node.Name
				if rng.Intn(25) == 0 {
					// A bin position always names the same node within an attempt.
					candidate, bin = "unknown-node", len(state.Nodes)
				}
				wantAllowed, wantReason, wantInvalid := oracleRequiredPodAffinityAllowsPlacement(pod, candidate, placements, removed)
				gotAllowed, gotReason, gotInvalid := requiredPodAffinityAllowsPlacement(pod, resolved, bin, candidate, placements)
				if wantAllowed != gotAllowed || wantReason != gotReason || wantInvalid != gotInvalid {
					t.Fatalf("case %d affinity pod %s on %s:\n got (%v, %q, %q)\nwant (%v, %q, %q)", c, pod.Name, candidate, gotAllowed, gotReason, gotInvalid, wantAllowed, wantReason, wantInvalid)
				}
				wantAllowed, wantReason, wantInvalid = oracleRequiredPodAntiAffinityAllowsPlacement(pod, candidate, placements, removed)
				gotAllowed, gotReason, gotInvalid = requiredPodAntiAffinityAllowsPlacement(pod, resolved, bin, candidate, placements)
				if wantAllowed != gotAllowed || wantReason != gotReason || wantInvalid != gotInvalid {
					t.Fatalf("case %d anti-affinity pod %s on %s:\n got (%v, %q, %q)\nwant (%v, %q, %q)", c, pod.Name, candidate, gotAllowed, gotReason, gotInvalid, wantAllowed, wantReason, wantInvalid)
				}
				checks++
				switch {
				case wantInvalid != "":
					outcomes["invalid"]++
				case !wantAllowed:
					outcomes["blocked"]++
				default:
					outcomes["allowed"]++
				}
			}
		}
	}
	// Every outcome class must be exercised, or the comparison proves little.
	for _, outcome := range []string{"allowed", "blocked", "invalid"} {
		if outcomes[outcome] == 0 {
			t.Fatalf("outcome %s never exercised: %v", outcome, outcomes)
		}
	}
	t.Logf("cases=%d checks=%d outcomes=%v", cases, checks, outcomes)
}

var interPodTestKeys = []string{corev1.LabelHostname, corev1.LabelTopologyZone, corev1.LabelTopologyRegion}

func randomInterPodTerm(rng *rand.Rand) nodeOptimizationRequiredPodAffinityTerm {
	key := interPodTestKeys[rng.Intn(len(interPodTestKeys))]
	namespaces := []string{"a"}
	if rng.Intn(3) == 0 {
		namespaces = []string{"a", "b"}
	} else if rng.Intn(4) == 0 {
		namespaces = []string{"b"}
	}
	app := fmt.Sprintf("g%d", rng.Intn(3))
	return nodeOptimizationRequiredPodAffinityTerm{
		TopologyKey:         key,
		TopologyRequirement: topologyRequirementForKey(key),
		Namespaces:          namespaces,
		Selector:            labels.SelectorFromSet(labels.Set{"app": app}),
		SortKey:             key + "\x00" + app,
	}
}

func randomInterPodTerms(rng *rand.Rand, probability int) []nodeOptimizationRequiredPodAffinityTerm {
	if rng.Intn(probability) != 0 {
		return nil
	}
	terms := []nodeOptimizationRequiredPodAffinityTerm{randomInterPodTerm(rng)}
	if rng.Intn(4) == 0 {
		terms = append(terms, randomInterPodTerm(rng))
	}
	sort.Slice(terms, func(i, j int) bool { return terms[i].SortKey < terms[j].SortKey })
	return terms
}

// randomInterPodState builds a small cluster with occasional missing or
// ambiguous topology, residents on unknown or removed nodes, cross-namespace
// terms and resident-only anti-affinity.
func randomInterPodState(rng *rand.Rand) (*nodeOptimizationInterPodAffinityState, []NodeOptimizationPodInput, string) {
	nodeCount := 2 + rng.Intn(5)
	state := &nodeOptimizationInterPodAffinityState{MovablePods: map[string]nodeOptimizationTopologyPod{}}
	for i := 0; i < nodeCount; i++ {
		topology := NodeOptimizationTopology{
			Hostname: fmt.Sprintf("host-%d", i),
			Zone:     fmt.Sprintf("zone-%d", rng.Intn(3)),
			Region:   "region-1",
		}
		switch rng.Intn(30) {
		case 0:
			topology.Hostname = ""
		case 1:
			topology.Zone = ""
		case 2:
			topology.Hostname = "host-0"
		case 3:
			topology.ZoneContradictory = true
		}
		state.Nodes = append(state.Nodes, NodeOptimizationSchedulingNode{Name: fmt.Sprintf("n-%d", i), Topology: topology})
	}
	removed := state.Nodes[rng.Intn(nodeCount)].Name
	nodeName := func() string {
		if rng.Intn(20) == 0 {
			return "outside-evidence"
		}
		return state.Nodes[rng.Intn(nodeCount)].Name
	}
	for i, fixedCount := 0, rng.Intn(8); i < fixedCount; i++ {
		namespace := "a"
		if rng.Intn(4) == 0 {
			namespace = "b"
		}
		state.FixedPods = append(state.FixedPods, nodeOptimizationTopologyPod{
			Namespace:                 namespace,
			Name:                      fmt.Sprintf("fixed-%02d", rng.Intn(40)*10+i),
			NodeName:                  nodeName(),
			Labels:                    map[string]string{"app": fmt.Sprintf("g%d", rng.Intn(3))},
			RequiredAntiAffinityTerms: randomInterPodTerms(rng, 3),
		})
	}
	sort.Slice(state.FixedPods, func(i, j int) bool {
		return nodeOptimizationTopologyPodSortKey(state.FixedPods[i]) < nodeOptimizationTopologyPodSortKey(state.FixedPods[j])
	})
	var pods []NodeOptimizationPodInput
	for i, movableCount := 0, 1+rng.Intn(7); i < movableCount; i++ {
		pod := nodeOptimizationTopologyPod{
			Namespace:                 "a",
			Name:                      fmt.Sprintf("m-%02d", rng.Intn(40)*10+i),
			NodeName:                  nodeName(),
			Labels:                    map[string]string{"app": fmt.Sprintf("g%d", rng.Intn(3))},
			RequiredAffinityTerms:     randomInterPodTerms(rng, 3),
			RequiredAntiAffinityTerms: randomInterPodTerms(rng, 3),
		}
		input := NodeOptimizationPodInput{
			Namespace:                 pod.Namespace,
			Name:                      pod.Name,
			requiredAffinityTerms:     pod.RequiredAffinityTerms,
			requiredAntiAffinityTerms: pod.RequiredAntiAffinityTerms,
			interPodAffinityState:     state,
		}
		if rng.Intn(30) != 0 {
			state.MovablePods[namespacedKey(pod.Namespace, pod.Name)] = pod
		}
		pods = append(pods, input)
	}
	return state, pods, removed
}

func randomPlacements(rng *rand.Rand, state *nodeOptimizationInterPodAffinityState, pods []NodeOptimizationPodInput, removed string) []NodeOptimizationPlacement {
	var placements []NodeOptimizationPlacement
	for _, pod := range pods {
		if rng.Intn(2) == 0 {
			continue
		}
		node := state.Nodes[rng.Intn(len(state.Nodes))].Name
		if node == removed {
			continue
		}
		placements = append(placements, NodeOptimizationPlacement{Namespace: pod.Namespace, PodName: pod.Name, NodeName: node})
	}
	return placements
}
