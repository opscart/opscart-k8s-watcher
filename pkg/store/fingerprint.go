package store

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// Fingerprint builds a stable, human-readable incident identity.
// Pod-name suffixes are stripped by the caller passing ownerName.
func Fingerprint(namespace, ownerKind, ownerName, issueType string) string {
	return namespace + "/" + ownerKind + "/" + ownerName + "/" + CanonicalIssueType(issueType)
}

// WorkloadFingerprintForPod is the legacy workload key derived from a pod
// name: the key every incident was written under before ownership was
// verified, and still the key for every Pod that is not Pod-scoped
// (ownership.Identity.PodScoped). Writers and readers choose between it and PodFingerprint
// only through IncidentFingerprint, so write/read symmetry holds.
//
// The owner segment is a grouping key, not a controller identity: it is
// never presented as a Deployment or any other kind. It must not be built
// from a resolved controller name either: that diverges from what was
// written (StatefulSet "prometheus" vs stored instance "prometheus-0") and
// the lookup silently misses.
func WorkloadFingerprintForPod(namespace, podName, issueType string) string {
	return Fingerprint(namespace, "Workload", OwnerNameFromPod(podName), issueType)
}

// PodScope is the fingerprint kind segment of a Pod-scoped finding.
const PodScope = "Pod"

// PodFingerprint is the incident identity of a Pod-scoped finding: the
// exact pod name, in a scope no workload key can occupy.
func PodFingerprint(namespace, podName, issueType string) string {
	return Fingerprint(namespace, PodScope, podName, issueType)
}

// IsPodFingerprint reports whether fingerprint is a Pod-scoped identity
// (PodFingerprint) rather than a workload, node or namespace key.
func IsPodFingerprint(fingerprint string) bool {
	parts := strings.SplitN(fingerprint, "/", 3)
	return len(parts) == 3 && parts[1] == PodScope
}

// IncidentFingerprint is the incident identity writers and readers derive
// for a pod-scoped finding, given the pod's resolved ownership.
//
// A Pod-scoped Pod (verified standalone, or with untrustworthy controller
// references of its own) is keyed by its exact name (PodFingerprint). The
// legacy workload key would strip a suffix from it ("trace-lab-1796224596"
// -> "trace-lab") and merge unrelated Pods with each other or with a real
// controller of that name. Records written under that key before ownership
// was verified stay where they are; they are not reassigned.
//
// Every other Pod keeps WorkloadFingerprintForPod, unchanged, so existing
// Deployment history continues across rollouts, StatefulSet instances stay
// separate, and opscart-scan (which holds no ReplicaSet evidence) derives
// the same key against a shared database. A partial chain (verified
// controller reference, parent evidence missing) also keeps that key: a new
// ReplicaSet not yet observed during a rollout is indistinguishable from
// any other, so continuity wins; it is never shown as the higher controller.
func IncidentFingerprint(namespace, podName, issueType string, id ownership.Identity) string {
	if id.PodScoped() {
		return PodFingerprint(namespace, podName, issueType)
	}
	return WorkloadFingerprintForPod(namespace, podName, issueType)
}

// OwnerNameFromPod derives the incident-identity owner segment from a pod
// name using string shape only.
//
// CONTRACT: StatefulSet pods (name-0, name-1, ...) intentionally keep their
// ordinal and remain INSTANCE-SCOPED — prometheus-0 and prometheus-1 carry
// separate incident histories (see "StatefulSet instance scoped" in the
// investigation UI and the {"prometheus-0", "prometheus-0"} store test).
// Do not "fix" this by stripping ordinals or substituting the owning
// StatefulSet's name: either change merges replica histories and orphans
// every previously stored fingerprint.
func OwnerNameFromPod(podName string) string {
	segments := strings.Split(podName, "-")

	// Deployment pods end in:
	// <replicaset-hash>-<five-character-pod-suffix>
	//
	// The final pod suffix may contain only letters, such as jxmtx.
	if len(segments) >= 3 {
		podSuffix := segments[len(segments)-1]
		replicaSetHash := segments[len(segments)-2]

		if looksLikePodSuffix(podSuffix) && looksLikeHash(replicaSetHash) {
			return strings.Join(segments[:len(segments)-2], "-")
		}
	}

	stripped := 0
	for stripped < 2 && len(segments) > 1 {
		last := segments[len(segments)-1]
		if !looksLikeHash(last) {
			break
		}
		segments = segments[:len(segments)-1]
		stripped++
	}

	if stripped == 0 {
		return podName
	}
	return strings.Join(segments, "-")
}

func looksLikePodSuffix(s string) bool {
	if len(s) != 5 {
		return false
	}

	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z')) {
			return false
		}
	}

	return true
}

// looksLikeHash reports whether s looks like a ReplicaSet/pod hash
// suffix: 5-10 lowercase alphanumeric characters containing at least
// one digit.
func looksLikeHash(s string) bool {
	if len(s) < 5 || len(s) > 10 {
		return false
	}
	hasDigit := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z':
			// ok
		default:
			return false
		}
	}
	return hasDigit
}
