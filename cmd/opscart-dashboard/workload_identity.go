package main

import (
	"fmt"

	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// Workload identity for pod-scoped findings comes only from the pass's
// resolved ownership (clusterScan.podIdentities, pkg/ownership): never from
// a pod name. A pod that was not observed, or whose ownership is unknown, is
// named as the Pod itself, with the gap recorded, rather than guessed.

// podIdentity returns the pass's resolved identity of a pod, and whether the
// pod was observed in that pass.
func (s *clusterScan) podIdentity(namespace, pod string) (ownership.Identity, bool) {
	if s == nil || s.podIdentities == nil {
		return ownership.Identity{}, false
	}
	id, ok := s.podIdentities[ownership.PodKey(namespace, pod)]
	return id, ok
}

// ownershipIndex is the pass's ownership evidence, or nil.
func (s *clusterScan) ownershipIndex() *ownership.Index {
	if s == nil {
		return nil
	}
	return s.owners
}

// incidentFingerprint is the fingerprint incident writers and readers derive
// for a War Room issue in this pass.
func (s *clusterScan) incidentFingerprint(issue warRoomIssue) string {
	switch {
	case issue.IsNode:
		return store.Fingerprint("cluster", "Node", issue.Resource, issue.Type)
	case isNamespaceFinding(issue):
		return namespaceIncidentFingerprint(issue.Namespace, issue.Type)
	}
	id, _ := s.podIdentity(issue.Namespace, issue.Resource)
	return store.IncidentFingerprint(issue.Namespace, issue.Resource, issue.Type, id)
}

// applyPodIdentity sets a pod-scoped issue's workload identity. A
// StatefulSet stays instance-scoped (the pod is the workload name), as the
// incident model requires.
func applyPodIdentity(issue *warRoomIssue, scan *clusterScan) {
	issue.WorkloadKind, issue.WorkloadName = ownership.KindPod, issue.Resource
	id, ok := scan.podIdentity(issue.Namespace, issue.Resource)
	if !ok {
		issue.Ownership, issue.OwnershipGap = ownership.Unknown, ownership.GapPodUnobserved
		return
	}
	issue.Ownership, issue.OwnershipGap = id.Evidence, id.Gap
	switch {
	case !id.Verified() || id.Standalone():
	case id.Kind == "StatefulSet":
		issue.WorkloadKind = id.Kind
	default:
		issue.WorkloadKind, issue.WorkloadName = id.Kind, id.Name
	}
}

// ownershipDisclosure states an incomplete ownership resolution for AI
// evidence and display, or "" when the identity is fully established.
func ownershipDisclosure(evidence ownership.Evidence, gap ownership.Gap) string {
	if evidence != ownership.Partial && evidence != ownership.Unknown {
		return ""
	}
	if gap == ownership.GapNone {
		return string(evidence)
	}
	return fmt.Sprintf("%s (%s)", evidence, gap)
}

// historyFingerprint selects the incident record an investigation reads for
// a pod. When the pod is observed, its current ownership decides, exactly as
// the writer derives it. When it is not observed (deleted, or live data
// unavailable), a Pod-scope record is preferred: one is written only for a
// Pod-scoped pod of exactly this name. Otherwise the legacy workload key
// applies.
func (srv *server) historyFingerprint(cluster, namespace, pod, issueType string, id ownership.Identity, observed bool) string {
	if observed {
		return store.IncidentFingerprint(namespace, pod, issueType, id)
	}
	podKey := store.PodFingerprint(namespace, pod, issueType)
	if srv.db != nil {
		if rec, err := srv.db.GetIncidentHistory(cluster, podKey); err == nil && rec != nil {
			return podKey
		}
	}
	return store.WorkloadFingerprintForPod(namespace, pod, issueType)
}

// retainedIdentityLabels are the Investigation heading and tracking scope
// when the pod is not observed and its history comes from the incident
// record alone. A Pod-scope record belongs to exactly this pod name; a legacy
// workload record is named as that record (kind unknown) and marked
// unverified, never as a Pod or a guessed controller.
func retainedIdentityLabels(pod, readFingerprint string) (label, tracking string) {
	if store.IsPodFingerprint(readFingerprint) {
		return "Pod/" + pod, "Pod scoped"
	}
	return "Workload/" + store.OwnerNameFromPod(pod), "Workload scoped · ownership unverified"
}

// legacyIdentity names the legacy workload record that also exists for a
// pod whose history is read under its Pod-scope key, or "" when there is
// none. That record groups findings by a name prefix: it may hold this
// pod's findings from before ownership was verified, or be another
// workload's own record (a Deployment of that name), so it is kept and
// named, never shown as this pod's history or used as its evidence.
func (srv *server) legacyIdentity(cluster, namespace, pod, issueType, readFingerprint string) string {
	if srv.db == nil || readFingerprint != store.PodFingerprint(namespace, pod, issueType) {
		return ""
	}
	legacy := store.WorkloadFingerprintForPod(namespace, pod, issueType)
	if rec, err := srv.db.GetIncidentHistory(cluster, legacy); err != nil || rec == nil {
		return ""
	}
	return "Workload/" + store.OwnerNameFromPod(pod)
}

// investigationIdentityLabels are the Investigation page's workload heading
// and tracking scope for a pod. A StatefulSet stays instance-scoped, and an
// incomplete resolution says so instead of naming a guessed controller.
func investigationIdentityLabels(id ownership.Identity, pod string) (label, tracking string) {
	switch {
	case id.Evidence == ownership.Unknown || id.Evidence == "":
		return "Pod/" + pod, "Pod scoped · ownership unverified"
	case id.Standalone():
		return "Pod/" + pod, "Pod scoped"
	case id.Kind == "StatefulSet":
		return id.Kind + "/" + id.Name, "StatefulSet instance scoped"
	case id.Evidence == ownership.Partial:
		return id.Kind + "/" + id.Name, id.Kind + " scoped · higher controller not established"
	}
	return id.Kind + "/" + id.Name, id.Kind + " scoped"
}
