package analyzer

import (
	"fmt"
	"sort"
)

// nodeOptimizationInterPodIndex is the inter-Pod affinity view of one removal
// attempt for one compiled inter-Pod state. It replaces a context that was
// rebuilt for every (Pod, candidate node) check: copying every cluster node,
// every fixed resident and every placement, then sorting them. Profiling
// (REL-1A F-05) attributed about 98% of allocated bytes to that rebuild, even
// for workloads with no inter-Pod rules.
//
// The index is built once per attempt and extended as placements are made.
// It is owned by one simulateSameShapeNodeCount call, so it is never shared
// across attempts, pools, clusters or goroutines.
//
// Residents are kept in insertion order. Each Pod's checks sort only the
// residents that can affect that Pod, by nodeOptimizationTopologyPodLess, and
// report the first conflict in that order. Reported residents are therefore
// independent of input and placement order.
type nodeOptimizationInterPodIndex struct {
	state           *nodeOptimizationInterPodAffinityState
	removedNodeName string

	// retainedNodes and nodeIndex are the cluster scheduling nodes except the
	// removed node. A duplicated name resolves to its last occurrence.
	retainedNodes []NodeOptimizationSchedulingNode
	nodeIndex     map[string]int

	// residents are fixed Pods not on the removed node, then placed Pods in
	// placement order. Fixed residents point into the shared, read-only state
	// rather than being copied for every attempt; placed residents live in
	// placed. residentNode is the resident's index in retainedNodes, or -1
	// when its node is outside the topology evidence.
	residents    []*nodeOptimizationTopologyPod
	residentNode []int
	placed       []nodeOptimizationTopologyPod

	// constrained lists residents that can affect an incoming Pod without the
	// incoming Pod having terms of its own: residents with required
	// anti-affinity, and residents whose node is outside the evidence (which
	// makes every check invalid input). When it is empty
	// and the incoming Pod has no required anti-affinity, the anti-affinity
	// check is constant time.
	constrained []int

	placementsSynced int
	placementError   string

	// binNodes memoizes each candidate bin's index in retainedNodes (-1 when
	// absent), so candidate lookups do not hash the node name per Pod.
	binNodes []int

	topologyReasons map[nodeOptimizationTopologyRequirement]string
}

func newNodeOptimizationInterPodIndex(
	state *nodeOptimizationInterPodAffinityState,
	removedNodeName string,
) *nodeOptimizationInterPodIndex {
	index := &nodeOptimizationInterPodIndex{
		state:           state,
		removedNodeName: removedNodeName,
		retainedNodes:   make([]NodeOptimizationSchedulingNode, 0, len(state.Nodes)),
		nodeIndex:       make(map[string]int, len(state.Nodes)),
		residents:       make([]*nodeOptimizationTopologyPod, 0, len(state.FixedPods)+len(state.MovablePods)),
		residentNode:    make([]int, 0, len(state.FixedPods)+len(state.MovablePods)),
		placed:          make([]nodeOptimizationTopologyPod, 0, len(state.MovablePods)),
	}
	for _, node := range state.Nodes {
		if node.Name == removedNodeName {
			continue
		}
		index.nodeIndex[node.Name] = len(index.retainedNodes)
		index.retainedNodes = append(index.retainedNodes, node)
	}
	for i := range state.FixedPods {
		if state.FixedPods[i].NodeName != removedNodeName {
			index.addResident(&state.FixedPods[i])
		}
	}
	return index
}

func (index *nodeOptimizationInterPodIndex) addResident(pod *nodeOptimizationTopologyPod) {
	nodeIndex, known := index.nodeIndex[pod.NodeName]
	if !known {
		nodeIndex = -1
	}
	position := len(index.residents)
	index.residents = append(index.residents, pod)
	index.residentNode = append(index.residentNode, nodeIndex)
	if !known || len(pod.RequiredAntiAffinityTerms) > 0 {
		index.constrained = append(index.constrained, position)
	}
}

// sync adds placements made since the last call. Placements only grow within
// one attempt, so the first placement absent from movable-Pod evidence stays
// the first one reported.
func (index *nodeOptimizationInterPodIndex) sync(placements []NodeOptimizationPlacement) {
	for ; index.placementsSynced < len(placements); index.placementsSynced++ {
		if index.placementError != "" {
			continue
		}
		placement := placements[index.placementsSynced]
		placedPod, found := index.state.MovablePods[namespacedKey(placement.Namespace, placement.PodName)]
		if !found {
			index.placementError = fmt.Sprintf(
				"placed pod %s/%s is absent from inter-Pod affinity movable-Pod evidence",
				placement.Namespace,
				placement.PodName,
			)
			continue
		}
		placedPod.NodeName = placement.NodeName
		// Residents never mutate, so a pointer into an earlier backing array
		// stays valid even if placed has to grow.
		index.placed = append(index.placed, placedPod)
		index.addResident(&index.placed[len(index.placed)-1])
	}
}

// topologyReason memoizes topologyEvidenceRequirementReason for the retained
// nodes. The result depends only on the requirement within one attempt.
func (index *nodeOptimizationInterPodIndex) topologyReason(requirement nodeOptimizationTopologyRequirement) string {
	if reason, ok := index.topologyReasons[requirement]; ok {
		return reason
	}
	if index.topologyReasons == nil {
		index.topologyReasons = make(map[nodeOptimizationTopologyRequirement]string, 3)
	}
	reason := topologyEvidenceRequirementReason(index.retainedNodes, requirement)
	index.topologyReasons[requirement] = reason
	return reason
}

func (index *nodeOptimizationInterPodIndex) binNode(bin int, name string) (int, bool) {
	for len(index.binNodes) <= bin {
		index.binNodes = append(index.binNodes, -2)
	}
	if index.binNodes[bin] == -2 {
		nodeIndex, ok := index.nodeIndex[name]
		if !ok {
			nodeIndex = -1
		}
		index.binNodes[bin] = nodeIndex
	}
	return index.binNodes[bin], index.binNodes[bin] >= 0
}

func (index *nodeOptimizationInterPodIndex) residentTopology(position int) (NodeOptimizationTopology, bool) {
	nodeIndex := index.residentNode[position]
	if nodeIndex < 0 {
		return NodeOptimizationTopology{}, false
	}
	return index.retainedNodes[nodeIndex].Topology, true
}

// nodeOptimizationTopologyPodLess orders residents exactly as comparing
// nodeOptimizationTopologyPodSortKey strings does: the key joins namespace,
// name and node with NUL, which sorts below every byte a Kubernetes name can
// contain, so the joined order equals the field-by-field order.
func nodeOptimizationTopologyPodLess(a, b nodeOptimizationTopologyPod) bool {
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.NodeName < b.NodeName
}

func (index *nodeOptimizationInterPodIndex) sortResidents(positions []int) {
	sort.SliceStable(positions, func(i, j int) bool {
		return nodeOptimizationTopologyPodLess(*index.residents[positions[i]], *index.residents[positions[j]])
	})
}

// nodeOptimizationInterPodIndexes holds one index per compiled inter-Pod state
// for one attempt. Production pools share one state across their Pods; direct
// callers may supply several.
type nodeOptimizationInterPodIndexes struct {
	removedNodeName string
	byState         map[*nodeOptimizationInterPodAffinityState]*nodeOptimizationInterPodIndex
	// current is the view of the one Pod being placed; Pods are placed one
	// at a time, so the view is reused instead of allocated per Pod.
	current nodeOptimizationInterPodPod
}

func (indexes *nodeOptimizationInterPodIndexes) forState(state *nodeOptimizationInterPodAffinityState) *nodeOptimizationInterPodIndex {
	if index := indexes.byState[state]; index != nil {
		return index
	}
	if indexes.byState == nil {
		indexes.byState = make(map[*nodeOptimizationInterPodAffinityState]*nodeOptimizationInterPodIndex, 1)
	}
	index := newNodeOptimizationInterPodIndex(state, indexes.removedNodeName)
	indexes.byState[state] = index
	return index
}

// nodeOptimizationInterPodPod holds the parts of one Pod's inter-Pod checks
// that do not depend on the candidate node. Placements do not change while
// one Pod is evaluated against the candidate nodes, so selector matching runs
// once per Pod and each candidate node only compares topology domains.
type nodeOptimizationInterPodPod struct {
	index         *nodeOptimizationInterPodIndex
	incoming      nodeOptimizationTopologyPod
	incomingFound bool

	prepared          bool
	preparedResidents int

	affinityEvidenceReason string
	affinityMatches        []int
	affinitySelfMatch      bool

	antiEvidenceReason string
	antiMatches        [][]int
	rejectors          []nodeOptimizationInterPodRejector
}

// nodeOptimizationInterPodRejector is a resident that can reject the incoming
// Pod: one outside the topology evidence, or one whose required anti-affinity
// terms select the incoming Pod.
type nodeOptimizationInterPodRejector struct {
	position int
	known    bool
	terms    []nodeOptimizationRequiredPodAffinityTerm
}

// forPod returns the view for the next Pod; it invalidates the previous view.
func (indexes *nodeOptimizationInterPodIndexes) forPod(pod NodeOptimizationPodInput) *nodeOptimizationInterPodPod {
	indexes.current = nodeOptimizationInterPodPod{}
	if pod.interPodAffinityState == nil {
		return &indexes.current
	}
	indexes.current.index = indexes.forState(pod.interPodAffinityState)
	indexes.current.incoming, indexes.current.incomingFound = pod.interPodAffinityState.MovablePods[namespacedKey(pod.Namespace, pod.Name)]
	return &indexes.current
}

// admit charges and performs this Pod's per-Pod preparation, then charges one
// candidate node's checks. It returns false when the meter refuses.
func (resolved *nodeOptimizationInterPodPod) admit(
	pod NodeOptimizationPodInput,
	placements []NodeOptimizationPlacement,
	meter *nodeOptimizationWorkMeter,
) bool {
	if resolved.index == nil {
		return true
	}
	if !resolved.prepared || resolved.index.placementsSynced != len(placements) {
		if !meter.charge(resolved.preparationWork(pod, placements)) {
			return false
		}
		resolved.prepare(pod, placements)
	}
	if units := resolved.candidateWork(pod); units > 0 {
		return meter.charge(units)
	}
	return true
}

func (resolved *nodeOptimizationInterPodPod) preparationWork(pod NodeOptimizationPodInput, placements []NodeOptimizationPlacement) int64 {
	index := resolved.index
	pending := int64(len(placements) - index.placementsSynced)
	residents := int64(len(index.residents)) + pending
	terms := int64(len(pod.requiredAffinityTerms) + len(pod.requiredAntiAffinityTerms))
	return 1 + pending + terms*residents + int64(len(index.constrained))
}

func (resolved *nodeOptimizationInterPodPod) candidateWork(pod NodeOptimizationPodInput) int64 {
	units := int64(len(resolved.affinityMatches) * len(pod.requiredAffinityTerms))
	for _, matches := range resolved.antiMatches {
		units += int64(len(matches))
	}
	for _, rejector := range resolved.rejectors {
		units += int64(len(rejector.terms)) + 1
	}
	return units
}

func (resolved *nodeOptimizationInterPodPod) prepare(pod NodeOptimizationPodInput, placements []NodeOptimizationPlacement) {
	index := resolved.index
	index.sync(placements)
	*resolved = nodeOptimizationInterPodPod{
		index:             index,
		incoming:          resolved.incoming,
		incomingFound:     resolved.incomingFound,
		prepared:          true,
		preparedResidents: len(index.residents),
	}
	if !resolved.incomingFound || index.placementError != "" {
		// Every check reports invalid evidence before using this preparation.
		return
	}
	resolved.prepareAffinity(pod)
	resolved.prepareAntiAffinity(pod)
}

func (resolved *nodeOptimizationInterPodPod) prepareAffinity(pod NodeOptimizationPodInput) {
	if len(pod.requiredAffinityTerms) == 0 {
		return
	}
	index := resolved.index
	for _, term := range pod.requiredAffinityTerms {
		if reason := index.topologyReason(term.TopologyRequirement); reason != "" {
			resolved.affinityEvidenceReason = fmt.Sprintf(
				"required pod affinity for pod %s cannot use %s: %s",
				podDisplayName(pod),
				term.TopologyKey,
				reason,
			)
			return
		}
	}
	for position, resident := range index.residents {
		if requiredPodMatchesAllAffinityTerms(pod.requiredAffinityTerms, *resident) {
			resolved.affinityMatches = append(resolved.affinityMatches, position)
		}
	}
	index.sortResidents(resolved.affinityMatches)
	resolved.affinitySelfMatch = requiredPodMatchesAllAffinityTerms(pod.requiredAffinityTerms, resolved.incoming)
}

func (resolved *nodeOptimizationInterPodPod) prepareAntiAffinity(pod NodeOptimizationPodInput) {
	index := resolved.index
	for _, term := range pod.requiredAntiAffinityTerms {
		if reason := index.topologyReason(term.TopologyRequirement); reason != "" {
			resolved.antiEvidenceReason = fmt.Sprintf(
				"required pod anti-affinity for pod %s cannot use %s: %s",
				podDisplayName(pod),
				term.TopologyKey,
				reason,
			)
			return
		}
	}

	rejectorPositions := make([]int, 0, len(index.constrained))
	rejectorTerms := make(map[int][]nodeOptimizationRequiredPodAffinityTerm, len(index.constrained))
	unusable, unusableTerm, unusableReason := -1, nodeOptimizationRequiredPodAffinityTerm{}, ""
	for _, position := range index.constrained {
		var selecting []nodeOptimizationRequiredPodAffinityTerm
		for _, term := range index.residents[position].RequiredAntiAffinityTerms {
			if !requiredPodAffinityTermMatchesPod(term, resolved.incoming) {
				continue
			}
			if reason := index.topologyReason(term.TopologyRequirement); reason != "" {
				if unusable < 0 || nodeOptimizationTopologyPodLess(*index.residents[position], *index.residents[unusable]) {
					unusable, unusableTerm, unusableReason = position, term, reason
				}
				break
			}
			selecting = append(selecting, term)
		}
		if index.residentNode[position] < 0 || len(selecting) > 0 {
			rejectorPositions = append(rejectorPositions, position)
			rejectorTerms[position] = selecting
		}
	}
	if unusable >= 0 {
		resident := index.residents[unusable]
		resolved.antiEvidenceReason = fmt.Sprintf(
			"required pod anti-affinity on resident pod %s/%s cannot use %s: %s",
			resident.Namespace,
			resident.Name,
			unusableTerm.TopologyKey,
			unusableReason,
		)
		return
	}

	resolved.antiMatches = make([][]int, len(pod.requiredAntiAffinityTerms))
	for termIndex, term := range pod.requiredAntiAffinityTerms {
		for position, resident := range index.residents {
			if requiredPodAffinityTermMatchesPod(term, *resident) {
				resolved.antiMatches[termIndex] = append(resolved.antiMatches[termIndex], position)
			}
		}
		index.sortResidents(resolved.antiMatches[termIndex])
	}

	index.sortResidents(rejectorPositions)
	resolved.rejectors = make([]nodeOptimizationInterPodRejector, 0, len(rejectorPositions))
	for _, position := range rejectorPositions {
		resolved.rejectors = append(resolved.rejectors, nodeOptimizationInterPodRejector{
			position: position,
			known:    index.residentNode[position] >= 0,
			terms:    rejectorTerms[position],
		})
	}
}

// candidate validates evidence in a fixed order: candidate node, incoming
// Pod, then placed Pods.
func (resolved *nodeOptimizationInterPodPod) candidate(
	pod NodeOptimizationPodInput,
	bin int,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
) (NodeOptimizationTopology, string) {
	index := resolved.index
	candidateIndex, ok := index.binNode(bin, candidateNodeName)
	if !ok {
		return NodeOptimizationTopology{}, fmt.Sprintf("candidate node %s is absent from inter-Pod affinity topology evidence", candidateNodeName)
	}
	if !resolved.incomingFound {
		return NodeOptimizationTopology{}, fmt.Sprintf("pod %s is absent from inter-Pod affinity movable-Pod evidence", podDisplayName(pod))
	}
	if !resolved.prepared || index.placementsSynced != len(placements) || resolved.preparedResidents != len(index.residents) {
		resolved.prepare(pod, placements)
	}
	if index.placementError != "" {
		return NodeOptimizationTopology{}, index.placementError
	}
	return index.retainedNodes[candidateIndex].Topology, ""
}

func requiredPodAffinityAllowsPlacement(
	pod NodeOptimizationPodInput,
	resolved *nodeOptimizationInterPodPod,
	bin int,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
) (bool, string, string) {
	if len(pod.requiredAffinityTerms) == 0 {
		return true, "", ""
	}
	if pod.interPodAffinityState == nil {
		return false, "", fmt.Sprintf("pod %s has required affinity without compiled scheduling state", podDisplayName(pod))
	}

	candidateTopology, contextReason := resolved.candidate(pod, bin, candidateNodeName, placements)
	if contextReason != "" {
		return false, "", contextReason
	}
	if resolved.affinityEvidenceReason != "" {
		return false, "", resolved.affinityEvidenceReason
	}
	if len(resolved.affinityMatches) == 0 {
		if resolved.affinitySelfMatch {
			// Kubernetes permits the first Pod in a self-affine group only when no
			// resident Pod matches the complete required term set anywhere.
			return true, "", ""
		}
		return false, fmt.Sprintf(
			"pod %s has no resident Pod matching its complete required affinity term set",
			podDisplayName(pod),
		), ""
	}

	index := resolved.index
	for _, term := range pod.requiredAffinityTerms {
		candidateDomain := topologyValueForKey(candidateTopology, term.TopologyKey)
		termSatisfied := false
		for _, position := range resolved.affinityMatches {
			topology, known := index.residentTopology(position)
			if !known {
				resident := index.residents[position]
				return false, "", fmt.Sprintf(
					"matching resident pod %s/%s references node %s outside required affinity evidence",
					resident.Namespace,
					resident.Name,
					resident.NodeName,
				)
			}
			if topologyValueForKey(topology, term.TopologyKey) == candidateDomain {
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

func requiredPodMatchesAllAffinityTerms(
	terms []nodeOptimizationRequiredPodAffinityTerm,
	pod nodeOptimizationTopologyPod,
) bool {
	if len(terms) == 0 {
		return false
	}
	for _, term := range terms {
		if !requiredPodAffinityTermMatchesPod(term, pod) {
			return false
		}
	}
	return true
}

// requiredPodAntiAffinityAllowsPlacement enforces the incoming Pod's required
// anti-affinity and every resident's required anti-affinity against the
// incoming Pod. Residents include fixed Pods anywhere in the cluster (other
// pools included) and Pods already placed in this attempt. A resident's terms
// are enforced even when the incoming Pod has no inter-Pod rules.
func requiredPodAntiAffinityAllowsPlacement(
	pod NodeOptimizationPodInput,
	resolved *nodeOptimizationInterPodPod,
	bin int,
	candidateNodeName string,
	placements []NodeOptimizationPlacement,
) (bool, string, string) {
	if pod.interPodAffinityState == nil {
		if len(pod.requiredAntiAffinityTerms) > 0 {
			return false, "", fmt.Sprintf("pod %s has required anti-affinity without compiled scheduling state", podDisplayName(pod))
		}
		return true, "", ""
	}
	candidateTopology, contextReason := resolved.candidate(pod, bin, candidateNodeName, placements)
	if contextReason != "" {
		return false, "", contextReason
	}
	if resolved.antiEvidenceReason != "" {
		return false, "", resolved.antiEvidenceReason
	}

	index := resolved.index
	for termIndex, term := range pod.requiredAntiAffinityTerms {
		candidateDomain := topologyValueForKey(candidateTopology, term.TopologyKey)
		for _, position := range resolved.antiMatches[termIndex] {
			resident := index.residents[position]
			topology, known := index.residentTopology(position)
			if !known {
				return false, "", fmt.Sprintf(
					"matching resident pod %s/%s references node %s outside required anti-affinity evidence",
					resident.Namespace,
					resident.Name,
					resident.NodeName,
				)
			}
			if topologyValueForKey(topology, term.TopologyKey) == candidateDomain {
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

	for _, rejector := range resolved.rejectors {
		resident := index.residents[rejector.position]
		if !rejector.known {
			return false, "", fmt.Sprintf(
				"resident pod %s/%s references node %s outside required anti-affinity evidence",
				resident.Namespace,
				resident.Name,
				resident.NodeName,
			)
		}
		topology, _ := index.residentTopology(rejector.position)
		for _, term := range rejector.terms {
			candidateDomain := topologyValueForKey(candidateTopology, term.TopologyKey)
			if topologyValueForKey(topology, term.TopologyKey) == candidateDomain {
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
