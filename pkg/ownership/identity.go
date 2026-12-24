// Package ownership resolves the Kubernetes workload a Pod belongs to from
// ownership evidence alone: controller owner references, followed through
// ReplicaSet and Job objects whose UIDs match. It never derives a controller
// from a name, a hash-like suffix, a label or a naming convention.
//
// It is the single resolution OpsCart uses for workload identity. Callers
// supply the parent objects they already hold (a cluster snapshot, or a
// request-scoped lookup); this package performs no Kubernetes reads.
package ownership

import (
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Evidence states how much of a Pod's controller chain was verified.
type Evidence string

const (
	// Controlled: the chain was followed to its top through parent objects
	// whose UIDs matched the references that named them.
	Controlled Evidence = "controlled"
	// Standalone: the Pod has no controller owner reference. Non-controller
	// references (garbage-collection owners) do not establish a workload.
	Standalone Evidence = "standalone"
	// Partial: the Pod's own controller is verified, but the next link could
	// not be established from the evidence available. The identity is the
	// strongest verified controller, never a guessed parent.
	Partial Evidence = "partial"
	// Unknown: ownership evidence is missing or contradictory. The identity
	// names the Pod itself and claims nothing about a controller.
	Unknown Evidence = "unknown"
)

// Gap explains a Partial or Unknown identity.
type Gap string

const (
	GapNone Gap = ""
	// GapParentUnavailable: the parent kind was not part of the evidence
	// (not acquired, or the read failed). Its absence proves nothing.
	GapParentUnavailable Gap = "parent_evidence_unavailable"
	// GapParentUnobserved: the evidence was complete and did not contain the
	// parent (deleted, or not yet observed).
	GapParentUnobserved Gap = "parent_unobserved"
	// GapParentReplaced: an object with the parent's name exists, but its UID
	// differs from the reference: it is a different incarnation.
	GapParentReplaced Gap = "parent_uid_mismatch"
	// GapConflictingControllers: more than one reference claims controller.
	GapConflictingControllers Gap = "conflicting_controllers"
	// GapMalformedReference: the controller reference lacks a kind, name or UID.
	GapMalformedReference Gap = "malformed_reference"
	// GapPodUnobserved: the Pod itself is not in the evidence.
	GapPodUnobserved Gap = "pod_unobserved"
)

// KindPod is the identity kind of a standalone or unresolved Pod.
const KindPod = "Pod"

// Identity is the workload a Pod belongs to.
type Identity struct {
	Namespace string
	Kind      string
	Name      string
	UID       string
	// Execution names the Job run when the workload is the Job's controller
	// (normally a CronJob), so a specific run stays attributable.
	Execution    string
	ExecutionUID string
	Evidence     Evidence
	Gap          Gap
}

// Standalone reports whether the Pod is verified to have no controller.
func (id Identity) Standalone() bool { return id.Evidence == Standalone }

// PodScoped reports whether the observed Pod is its own incident subject:
// it has no controller, or its own controller references cannot be trusted
// (conflicting or malformed), so no workload may be attributed to it. Both
// are decided by the Pod's references alone, never by parent evidence, so
// every caller with the Pod object agrees. A partial chain is not
// Pod-scoped: its controller reference is verified.
func (id Identity) PodScoped() bool {
	return id.Evidence == Standalone || id.Evidence == Unknown && id.Gap != GapPodUnobserved
}

// Verified reports whether Kind/Name is established by ownership evidence:
// a full chain, a verified standalone Pod, or the strongest verified link of
// a partial chain.
func (id Identity) Verified() bool { return id.Evidence != Unknown && id.Evidence != "" }

// Parents supplies the ReplicaSet and Job objects controller references
// name. A nil object with known=true means the evidence was complete and did
// not contain it; known=false means the evidence is unavailable.
type Parents interface {
	ReplicaSet(namespace, name string) (rs *appsv1.ReplicaSet, known bool)
	Job(namespace, name string) (job *batchv1.Job, known bool)
}

// Resolve returns pod's workload identity. parents may be nil, in which case
// a ReplicaSet- or Job-controlled Pod resolves Partial.
//
// Traversal is fixed at two links, Pod -> ReplicaSet|Job -> controller, so it
// is bounded and cannot cycle. Other controllers (StatefulSet, DaemonSet,
// custom resources) are taken as the workload from the Pod's own verified
// reference; their objects are not followed.
func Resolve(pod *corev1.Pod, parents Parents) Identity {
	if pod == nil {
		return Identity{Kind: KindPod, Evidence: Unknown, Gap: GapPodUnobserved}
	}
	self := Identity{Namespace: pod.Namespace, Kind: KindPod, Name: pod.Name, UID: string(pod.UID)}
	ref, gap := controllerOf(pod.OwnerReferences)
	switch {
	case gap != GapNone:
		self.Evidence, self.Gap = Unknown, gap
		return self
	case ref == nil:
		self.Evidence = Standalone
		return self
	}
	direct := Identity{Namespace: pod.Namespace, Kind: ref.Kind, Name: ref.Name, UID: string(ref.UID), Evidence: Controlled}
	switch ref.Kind {
	case "ReplicaSet":
		return throughReplicaSet(direct, parents)
	case "Job":
		return throughJob(direct, parents)
	}
	return direct
}

func throughReplicaSet(direct Identity, parents Parents) Identity {
	var rs *appsv1.ReplicaSet
	known := false
	if parents != nil {
		rs, known = parents.ReplicaSet(direct.Namespace, direct.Name)
	}
	var meta *metav1.ObjectMeta
	if rs != nil {
		meta = &rs.ObjectMeta
	}
	return throughParent(direct, meta, known, false)
}

func throughJob(direct Identity, parents Parents) Identity {
	var job *batchv1.Job
	known := false
	if parents != nil {
		job, known = parents.Job(direct.Namespace, direct.Name)
	}
	var meta *metav1.ObjectMeta
	if job != nil {
		meta = &job.ObjectMeta
	}
	return throughParent(direct, meta, known, true)
}

// throughParent follows one more controller link from the verified direct
// controller, whose object is parent. keepExecution records the direct
// controller as the run when a higher controller is found.
func throughParent(direct Identity, parent *metav1.ObjectMeta, known, keepExecution bool) Identity {
	switch {
	case parent == nil && !known:
		return partial(direct, GapParentUnavailable)
	case parent == nil:
		return partial(direct, GapParentUnobserved)
	case parent.Namespace != direct.Namespace || parent.Name != direct.Name:
		return partial(direct, GapParentUnobserved)
	case string(parent.UID) != direct.UID:
		return partial(direct, GapParentReplaced)
	}
	ref, gap := controllerOf(parent.OwnerReferences)
	switch {
	case gap != GapNone:
		return partial(direct, gap)
	case ref == nil:
		return direct // verified standalone ReplicaSet or Job
	}
	top := Identity{Namespace: direct.Namespace, Kind: ref.Kind, Name: ref.Name, UID: string(ref.UID), Evidence: Controlled}
	if keepExecution {
		top.Execution, top.ExecutionUID = direct.Name, direct.UID
	}
	return top
}

func partial(id Identity, gap Gap) Identity {
	id.Evidence, id.Gap = Partial, gap
	return id
}

// controllerOf returns the single controller reference, nil when there is
// none, or a gap when references conflict or the controller is malformed.
func controllerOf(refs []metav1.OwnerReference) (*metav1.OwnerReference, Gap) {
	var controller *metav1.OwnerReference
	for i := range refs {
		if refs[i].Controller == nil || !*refs[i].Controller {
			continue
		}
		if controller != nil {
			return nil, GapConflictingControllers
		}
		controller = &refs[i]
	}
	if controller != nil && (controller.Kind == "" || controller.Name == "" || controller.UID == "") {
		return nil, GapMalformedReference
	}
	return controller, GapNone
}
