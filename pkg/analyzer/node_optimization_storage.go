package analyzer

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

// NodeOptimizationStorageEvidence is an immutable-by-convention index over
// already-acquired PVC and PV snapshots. Building and consuming it performs no
// Kubernetes, CSI, or cloud API calls.
type NodeOptimizationStorageEvidence struct {
	PersistentVolumeClaimCount          int
	PersistentVolumeCount               int
	DuplicatePersistentVolumeClaimCount int
	DuplicatePersistentVolumeCount      int
	EvidenceIncomplete                  bool
	Warnings                            []string

	claimsByKey          map[string]corev1.PersistentVolumeClaim
	volumesByName        map[string]corev1.PersistentVolume
	duplicateClaimKeys   map[string]struct{}
	duplicateVolumeNames map[string]struct{}
}

// BuildNodeOptimizationStorageEvidence indexes caller-provided snapshots. The
// stored API objects are deep-copied so later caller mutation cannot change a
// simulation.
func BuildNodeOptimizationStorageEvidence(
	claims []corev1.PersistentVolumeClaim,
	volumes []corev1.PersistentVolume,
) NodeOptimizationStorageEvidence {
	result := NodeOptimizationStorageEvidence{
		PersistentVolumeClaimCount: len(claims),
		PersistentVolumeCount:      len(volumes),
		claimsByKey:                make(map[string]corev1.PersistentVolumeClaim, len(claims)),
		volumesByName:              make(map[string]corev1.PersistentVolume, len(volumes)),
		duplicateClaimKeys:         make(map[string]struct{}),
		duplicateVolumeNames:       make(map[string]struct{}),
	}

	claimCounts := make(map[string]int, len(claims))
	invalidClaimIdentities := make(map[string]struct{})
	for _, claim := range claims {
		key := namespacedKey(claim.Namespace, claim.Name)
		claimCounts[key]++
		if strings.TrimSpace(claim.Namespace) == "" || strings.TrimSpace(claim.Name) == "" {
			invalidClaimIdentities[key] = struct{}{}
		}
	}
	claimKeys := sortedStringIntMapKeys(claimCounts)
	for _, key := range claimKeys {
		if claimCounts[key] > 1 {
			result.duplicateClaimKeys[key] = struct{}{}
			result.DuplicatePersistentVolumeClaimCount++
			result.EvidenceIncomplete = true
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"duplicate PersistentVolumeClaim identity %q appears %d times in storage evidence",
				displayNamespacedKey(key),
				claimCounts[key],
			))
		}
	}
	invalidClaimKeys := sortedStringSetKeys(invalidClaimIdentities)
	for _, key := range invalidClaimKeys {
		result.EvidenceIncomplete = true
		result.Warnings = append(result.Warnings, fmt.Sprintf(
			"PersistentVolumeClaim storage evidence contains incomplete identity %q",
			displayNamespacedKey(key),
		))
	}
	for _, claim := range claims {
		key := namespacedKey(claim.Namespace, claim.Name)
		if claimCounts[key] != 1 {
			continue
		}
		if _, invalid := invalidClaimIdentities[key]; invalid {
			continue
		}
		result.claimsByKey[key] = *claim.DeepCopy()
	}

	volumeCounts := make(map[string]int, len(volumes))
	for _, volume := range volumes {
		volumeCounts[volume.Name]++
	}
	volumeNames := sortedStringIntMapKeys(volumeCounts)
	for _, name := range volumeNames {
		if strings.TrimSpace(name) == "" {
			result.EvidenceIncomplete = true
			result.Warnings = append(result.Warnings, "PersistentVolume storage evidence contains an empty identity")
		}
		if volumeCounts[name] > 1 {
			result.duplicateVolumeNames[name] = struct{}{}
			result.DuplicatePersistentVolumeCount++
			result.EvidenceIncomplete = true
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"duplicate PersistentVolume identity %q appears %d times in storage evidence",
				name,
				volumeCounts[name],
			))
		}
	}
	for _, volume := range volumes {
		if strings.TrimSpace(volume.Name) == "" || volumeCounts[volume.Name] != 1 {
			continue
		}
		result.volumesByName[volume.Name] = *volume.DeepCopy()
	}

	sort.Strings(result.Warnings)
	return result
}

func podReferencesPersistentVolumeClaim(pod corev1.Pod) bool {
	for _, volume := range pod.Spec.Volumes {
		if volume.PersistentVolumeClaim != nil {
			return true
		}
	}
	return false
}

func podPersistentVolumeClaimNames(pod corev1.Pod) ([]string, string) {
	claimSet := make(map[string]struct{})
	for _, volume := range pod.Spec.Volumes {
		if volume.PersistentVolumeClaim == nil {
			continue
		}
		claimName := strings.TrimSpace(volume.PersistentVolumeClaim.ClaimName)
		if claimName == "" {
			return nil, fmt.Sprintf("pod %s/%s has a PersistentVolumeClaim volume with an empty claimName", pod.Namespace, pod.Name)
		}
		claimSet[claimName] = struct{}{}
	}
	return sortedStringSetKeys(claimSet), ""
}

// nodeOptimizationPodStorage is what a Pod's persistent storage allows.
type nodeOptimizationPodStorage struct {
	// eligible is the exact candidate-node intersection of every bound PV's
	// node affinity; it is meaningful only when persistent is true.
	eligible   []string
	persistent bool
	// azureFiles reports that at least one claim is a shared Azure Files
	// volume, whose mount availability is not verified.
	azureFiles bool
	// classMismatches maps each fully bound Azure Files claim whose
	// StorageClass differs from its volume's to the class detail; the
	// mismatch is a configuration warning, not a constraint.
	classMismatches map[string]string
}

// podStorageEligibleNodeNames resolves Pod -> PVC -> PV and returns the exact
// candidate-node intersection imposed by all bound PV node affinities, or
// the first constraint that keeps the Pod's storage from being modeled.
func podStorageEligibleNodeNames(
	pod corev1.Pod,
	nodes []NodeOptimizationSchedulingNode,
	evidence *NodeOptimizationStorageEvidence,
	claimPodCounts map[string]int,
) (nodeOptimizationPodStorage, *nodeOptimizationConstraintIssue) {
	var result nodeOptimizationPodStorage
	claimNames, reason := podPersistentVolumeClaimNames(pod)
	if reason != "" {
		return result, storageConstraintIssue("pvc_claim_name_empty", "Pod has a PersistentVolumeClaim volume with an empty claimName")
	}
	if len(claimNames) == 0 {
		return result, nil
	}
	result.persistent = true
	if evidence == nil {
		return result, storageConstraintIssue("storage_evidence_unavailable", "Pod references persistent storage, but PVC/PV storage evidence is unavailable")
	}

	eligible := make(map[string]struct{}, len(nodes))
	nodesByName := make(map[string]NodeOptimizationSchedulingNode, len(nodes))
	for _, node := range nodes {
		eligible[node.Name] = struct{}{}
		nodesByName[node.Name] = node
	}

	for _, claimName := range claimNames {
		claimKey := namespacedKey(pod.Namespace, claimName)
		claimDisplay := pod.Namespace + "/" + claimName
		if _, duplicate := evidence.duplicateClaimKeys[claimKey]; duplicate {
			return result, storageConstraintIssue("pvc_identity_duplicate", "Pod references a PersistentVolumeClaim whose identity is duplicated in storage evidence").withClaim(claimDisplay)
		}
		claim, found := evidence.claimsByKey[claimKey]
		if !found {
			return result, storageConstraintIssue("pvc_missing", "Pod references a missing PersistentVolumeClaim").withClaim(claimDisplay)
		}
		if claim.DeletionTimestamp != nil {
			return result, storageConstraintIssue("pvc_terminating", "PersistentVolumeClaim is terminating").withClaim(claimDisplay)
		}
		if claim.Status.Phase != corev1.ClaimBound {
			return result, storageConstraintIssue("pvc_not_bound", "PersistentVolumeClaim is not Bound; late binding is not modeled").
				withClaim(claimDisplay).withDetail(fmt.Sprintf("phase %q", claim.Status.Phase))
		}
		volumeName := strings.TrimSpace(claim.Spec.VolumeName)
		if volumeName == "" {
			return result, storageConstraintIssue("pvc_volume_name_missing", "Bound PersistentVolumeClaim has no spec.volumeName").withClaim(claimDisplay)
		}
		if _, duplicate := evidence.duplicateVolumeNames[volumeName]; duplicate {
			return result, storageConstraintIssue("pv_identity_duplicate", "PersistentVolumeClaim references a PersistentVolume whose identity is duplicated in storage evidence").withClaim(claimDisplay).withVolume(volumeName)
		}
		volume, found := evidence.volumesByName[volumeName]
		if !found {
			return result, storageConstraintIssue("pv_missing", "PersistentVolumeClaim references a missing PersistentVolume").withClaim(claimDisplay).withVolume(volumeName)
		}
		if bindingReason := persistentVolumeBindingEvidenceReason(claim, volume); bindingReason != "" {
			return result, storageConstraintIssue("pv_binding_mismatch", "PersistentVolume binding evidence does not confirm the claim").
				withClaim(claimDisplay).withVolume(volume.Name).withDetail(bindingReason)
		}
		source := identifyPersistentVolumeSource(volume)
		accessMode := storageAccessModeLabel(claim, volume)
		sourceIssue := func(code, constraint string) *nodeOptimizationConstraintIssue {
			return storageConstraintIssue(code, constraint).withClaim(claimDisplay).withVolume(volume.Name).withSource(source.label, accessMode)
		}
		switch source.kind {
		case storageKindAzureFiles:
			issue, classWarning := azureFilesSharedVolumeIssue(claim, volume, source)
			if issue != nil {
				return result, issue
			}
			result.azureFiles = true
			if classWarning != "" {
				if result.classMismatches == nil {
					result.classMismatches = make(map[string]string)
				}
				result.classMismatches[claimDisplay] = classWarning
			}
		case storageKindNFS, storageKindLocal:
			if persistentVolumeUsesReadWriteOncePod(claim, volume) {
				return result, sourceIssue("access_mode_rwop_unsupported", "PersistentVolumeClaim uses ReadWriteOncePod, whose exclusive-use semantics are not modeled")
			}
			if persistentVolumeUsesReadWriteOnce(claim, volume) && claimPodCounts[claimKey] > 1 {
				return result, sourceIssue("access_mode_rwo_shared", "ReadWriteOnce PersistentVolumeClaim is referenced by several continuing Pods; shared multi-attach placement is not modeled").
					withDetail(fmt.Sprintf("%d continuing Pods", claimPodCounts[claimKey]))
			}
			if source.kind == storageKindLocal && (volume.Spec.NodeAffinity == nil || volume.Spec.NodeAffinity.Required == nil) {
				return result, sourceIssue("local_pv_without_node_affinity", "local PersistentVolume has no required node affinity and cannot be treated as portable")
			}
		case storageKindAmbiguous:
			return result, sourceIssue("pv_source_ambiguous", "PersistentVolume does not identify exactly one volume source")
		default:
			if volume.Spec.CSI != nil {
				return result, sourceIssue("pv_source_unsupported", "PersistentVolume uses a CSI driver whose attachment limits and driver-specific scheduling constraints are not modeled")
			}
			return result, sourceIssue("pv_source_unsupported", "PersistentVolume uses a volume source whose attachment and driver-specific scheduling constraints are not modeled")
		}

		required := (*corev1.NodeSelector)(nil)
		if volume.Spec.NodeAffinity != nil {
			required = volume.Spec.NodeAffinity.Required
		}
		if required == nil {
			continue
		}
		if affinityReason := persistentVolumeNodeAffinityUnsupportedReason(volume.Name, required.NodeSelectorTerms); affinityReason != "" {
			return result, sourceIssue("pv_node_affinity_unsupported", "PersistentVolume node affinity is invalid or unsupported").withDetail(affinityReason)
		}
		if topologyReason := persistentVolumeTopologyEvidenceReason(nodes, required.NodeSelectorTerms); topologyReason != "" {
			return result, sourceIssue("pv_node_affinity_evidence", "PersistentVolume node affinity cannot be evaluated against node topology evidence").withDetail(topologyReason)
		}
		for _, node := range nodes {
			if _, stillEligible := eligible[node.Name]; !stillEligible {
				continue
			}
			if !nodeMatchesPersistentVolumeNodeAffinity(node.Labels, required.NodeSelectorTerms) {
				delete(eligible, node.Name)
			}
		}
	}

	if _, observedNodeFound := nodesByName[pod.Spec.NodeName]; !observedNodeFound {
		return result, storageConstraintIssue("storage_observed_node_out_of_scope", "Pod's observed node is absent from its storage scheduling scope").withDetail("node " + pod.Spec.NodeName)
	}
	if _, observedNodeEligible := eligible[pod.Spec.NodeName]; len(eligible) > 0 && !observedNodeEligible {
		return result, storageConstraintIssue("storage_observed_node_ineligible", "Pod is observed on a node that does not satisfy its PersistentVolume node-affinity intersection").withDetail("node " + pod.Spec.NodeName)
	}

	result.eligible = sortedStringSetKeys(eligible)
	return result, nil
}

func persistentVolumeBindingEvidenceReason(
	claim corev1.PersistentVolumeClaim,
	volume corev1.PersistentVolume,
) string {
	if volume.DeletionTimestamp != nil {
		return fmt.Sprintf("PersistentVolume %s is terminating", volume.Name)
	}
	if volume.Status.Phase != corev1.VolumeBound {
		return fmt.Sprintf("PersistentVolume %s is %s, not Bound", volume.Name, volume.Status.Phase)
	}
	if volume.Spec.ClaimRef == nil {
		return fmt.Sprintf("PersistentVolume %s has no claimRef for Bound PersistentVolumeClaim %s/%s", volume.Name, claim.Namespace, claim.Name)
	}
	claimRef := volume.Spec.ClaimRef
	if claimRef.Namespace != claim.Namespace || claimRef.Name != claim.Name {
		return fmt.Sprintf(
			"PersistentVolume %s claimRef %s/%s does not match PersistentVolumeClaim %s/%s",
			volume.Name,
			claimRef.Namespace,
			claimRef.Name,
			claim.Namespace,
			claim.Name,
		)
	}
	if claim.UID == "" || claimRef.UID == "" {
		return fmt.Sprintf("PersistentVolume %s and PersistentVolumeClaim %s/%s lack complete binding UID evidence", volume.Name, claim.Namespace, claim.Name)
	}
	if claimRef.UID != claim.UID {
		return fmt.Sprintf(
			"PersistentVolume %s claimRef UID %q does not match PersistentVolumeClaim %s/%s UID %q",
			volume.Name,
			claimRef.UID,
			claim.Namespace,
			claim.Name,
			claim.UID,
		)
	}
	return ""
}

func persistentVolumeUsesReadWriteOncePod(
	claim corev1.PersistentVolumeClaim,
	volume corev1.PersistentVolume,
) bool {
	for _, mode := range claim.Spec.AccessModes {
		if mode == corev1.ReadWriteOncePod {
			return true
		}
	}
	for _, mode := range volume.Spec.AccessModes {
		if mode == corev1.ReadWriteOncePod {
			return true
		}
	}
	return false
}

func persistentVolumeUsesReadWriteOnce(
	claim corev1.PersistentVolumeClaim,
	volume corev1.PersistentVolume,
) bool {
	for _, mode := range claim.Spec.AccessModes {
		if mode == corev1.ReadWriteOnce {
			return true
		}
	}
	for _, mode := range volume.Spec.AccessModes {
		if mode == corev1.ReadWriteOnce {
			return true
		}
	}
	return false
}

func persistentVolumeNodeAffinityUnsupportedReason(name string, terms []corev1.NodeSelectorTerm) string {
	for termIndex, term := range terms {
		if len(term.MatchFields) > 0 {
			return fmt.Sprintf("PersistentVolume %s node affinity term %d uses matchFields, which is not modeled", name, termIndex)
		}
		for expressionIndex, expression := range term.MatchExpressions {
			if _, reason := nodeSelectorRequirement(expression); reason != "" {
				return fmt.Sprintf(
					"PersistentVolume %s node affinity term %d expression %d is invalid or unsupported: %s",
					name,
					termIndex,
					expressionIndex,
					reason,
				)
			}
		}
	}
	return ""
}

func persistentVolumeTopologyEvidenceReason(
	nodes []NodeOptimizationSchedulingNode,
	terms []corev1.NodeSelectorTerm,
) string {
	requirement := nodeOptimizationTopologyRequirement{}
	for _, term := range terms {
		for _, expression := range term.MatchExpressions {
			switch expression.Key {
			case corev1.LabelHostname:
				requirement.Hostname = true
			case corev1.LabelTopologyZone, corev1.LabelFailureDomainBetaZone:
				requirement.Zone = true
			case corev1.LabelTopologyRegion, corev1.LabelFailureDomainBetaRegion:
				requirement.Region = true
			}
		}
	}
	return topologyEvidenceRequirementReason(nodes, requirement)
}

func nodeSelectorRequirement(expression corev1.NodeSelectorRequirement) (*labels.Requirement, string) {
	var operator selection.Operator
	switch expression.Operator {
	case corev1.NodeSelectorOpIn:
		operator = selection.In
	case corev1.NodeSelectorOpNotIn:
		operator = selection.NotIn
	case corev1.NodeSelectorOpExists:
		operator = selection.Exists
	case corev1.NodeSelectorOpDoesNotExist:
		operator = selection.DoesNotExist
	case corev1.NodeSelectorOpGt:
		operator = selection.GreaterThan
	case corev1.NodeSelectorOpLt:
		operator = selection.LessThan
	default:
		return nil, fmt.Sprintf("unsupported node selector operator %q", expression.Operator)
	}
	requirement, err := labels.NewRequirement(expression.Key, operator, expression.Values)
	if err != nil {
		return nil, err.Error()
	}
	return requirement, ""
}

func nodeSelectorRequirementMatches(labelsMap map[string]string, expression corev1.NodeSelectorRequirement) bool {
	requirement, reason := nodeSelectorRequirement(expression)
	if reason != "" {
		return false
	}
	return requirement.Matches(labels.Set(labelsMap))
}

func nodeMatchesPersistentVolumeNodeAffinity(labelsMap map[string]string, terms []corev1.NodeSelectorTerm) bool {
	for _, term := range terms {
		if len(term.MatchExpressions) == 0 && len(term.MatchFields) == 0 {
			continue
		}
		if len(term.MatchFields) > 0 {
			continue
		}
		matches := true
		for _, expression := range term.MatchExpressions {
			if !nodeSelectorRequirementMatches(labelsMap, expression) {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func sortedStringIntMapKeys(values map[string]int) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringSetKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func intersectSortedNodeNames(left, right []string) []string {
	rightSet := make(map[string]struct{}, len(right))
	for _, name := range right {
		rightSet[name] = struct{}{}
	}
	intersection := make([]string, 0, len(left))
	for _, name := range left {
		if _, found := rightSet[name]; found {
			intersection = append(intersection, name)
		}
	}
	sort.Strings(intersection)
	return intersection
}

func displayNamespacedKey(key string) string {
	return strings.ReplaceAll(key, "\x00", "/")
}
