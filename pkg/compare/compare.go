// Package compare reports how the workloads of one namespace differ from
// those of another, in the same cluster or in two.
//
// It is a pure function of two published snapshots: it makes no Kubernetes
// call, keeps no state, logs nothing and never modifies a snapshot object.
// The result holds only projected fields, so it can be rendered, exported or
// serialized as it is. What is compared, normalized, protected and left out
// is defined in docs/Workload-Comparison.md and policy.go.
//
// CompareConfigMaps does the same for two ConfigMap inventories. A reader
// outside this package reads them for one request and passes them without
// their values; see docs/ConfigMap-Comparison.md.
package compare

import (
	"errors"
	"fmt"
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// Kind is a workload kind the engine supports.
type Kind string

const (
	Deployment  Kind = "Deployment"
	StatefulSet Kind = "StatefulSet"
	DaemonSet   Kind = "DaemonSet"
)

// Kinds returns every supported kind in result order.
func Kinds() []Kind { return []Kind{Deployment, StatefulSet, DaemonSet} }

func (k Kind) resource() clusterstate.ResourceKind {
	switch k {
	case Deployment:
		return clusterstate.ResourceDeployments
	case StatefulSet:
		return clusterstate.ResourceStatefulSets
	case DaemonSet:
		return clusterstate.ResourceDaemonSets
	}
	return ""
}

// scalable reports whether the kind has a replica count that a
// HorizontalPodAutoscaler can own.
func (k Kind) scalable() bool { return k == Deployment || k == StatefulSet }

// Side is one namespace of one cluster. A nil Snapshot is valid and means
// that nothing is known about the cluster.
type Side struct {
	Cluster   string
	Namespace string
	Snapshot  *clusterstate.ClusterSnapshot
}

// Request is one comparison.
type Request struct {
	Reference Side
	Target    Side
	// Kinds limits the comparison; empty means every supported kind.
	Kinds []Kind
	// Policy is the field policy to apply; empty means CurrentPolicy.
	Policy PolicyVersion
}

var (
	ErrNamespace = errors.New("a namespace is required")
	ErrCluster   = errors.New("the snapshot belongs to another cluster")
	ErrSnapshot  = errors.New("two namespaces of one cluster must use the same snapshot")
	ErrKind      = errors.New("unsupported workload kind")
	ErrPolicy    = errors.New("unsupported comparison policy")
)

func (r Request) validate() error {
	for _, s := range []Side{r.Reference, r.Target} {
		if s.Namespace == "" {
			return ErrNamespace
		}
		if s.Snapshot != nil && s.Snapshot.ClusterID() != s.Cluster {
			return fmt.Errorf("%w: got %q, want %q", ErrCluster, s.Snapshot.ClusterID(), s.Cluster)
		}
	}
	// Two snapshots of one cluster can be of different moments, even with the
	// same generation. A change between them would look like drift.
	if r.Reference.Cluster == r.Target.Cluster && r.Reference.Snapshot != r.Target.Snapshot {
		return ErrSnapshot
	}
	for _, k := range r.Kinds {
		if k.resource() == "" {
			return fmt.Errorf("%w: %q", ErrKind, k)
		}
	}
	if r.Policy != "" && r.Policy != CurrentPolicy {
		return fmt.Errorf("%w: %q", ErrPolicy, r.Policy)
	}
	return nil
}

// Compare compares the reference with the target. It fails only for an
// invalid request; missing or untrustworthy evidence is part of the result.
// It is safe to call concurrently on the same snapshots.
func Compare(req Request) (*Result, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	var ref, tgt inventory
	if req.Reference.Snapshot != nil && req.Reference.Snapshot == req.Target.Snapshot {
		// Resources copies every collection, so read a shared snapshot once.
		resources := req.Reference.Snapshot.Resources()
		ref, tgt = newInventory(req.Reference, resources), newInventory(req.Target, resources)
	} else {
		ref, tgt = loadInventory(req.Reference), loadInventory(req.Target)
	}

	kinds := slices.DeleteFunc(Kinds(), func(k Kind) bool {
		return len(req.Kinds) > 0 && !slices.Contains(req.Kinds, k)
	})
	result := &Result{
		Policy:    CurrentPolicy,
		Reference: ref.scope(req.Reference, kinds),
		Target:    tgt.scope(req.Target, kinds),
		Workloads: []Workload{},
	}
	for _, kind := range kinds {
		evidence := evidenceFor(kind.resource(), ref, tgt)
		result.Evidence = append(result.Evidence, evidence)
		result.Excluded = append(result.Excluded, KindExclusions{Kind: kind, Categories: Exclusions(kind)})
		result.Workloads = append(result.Workloads, compareKind(kind, evidence, ref, tgt)...)
	}
	if slices.ContainsFunc(kinds, Kind.scalable) {
		result.Evidence = append(result.Evidence, evidenceFor(clusterstate.ResourceHorizontalPodAutoscalers, ref, tgt))
	}
	result.Evidence = append(result.Evidence, evidenceFor(clusterstate.ResourceNamespaces, ref, tgt))
	for i := range result.Workloads {
		result.Summary.add(&result.Workloads[i])
	}
	return result, nil
}

// compareKind pairs one kind's workloads by exact name, in name order.
func compareKind(kind Kind, evidence Evidence, ref, tgt inventory) []Workload {
	refs, tgts := ref.workloads[kind], tgt.workloads[kind]
	rows := make([]Workload, 0, max(len(refs), len(tgts)))
	match(refs, tgts, func(w *workload) string { return w.name }, func(name string, r, t []*workload) {
		row := Workload{Kind: kind, Name: name, Configuration: ConfigurationNotComparable}
		if !evidence.Reference.current() {
			row.Reasons = append(row.Reasons, ReasonReferenceNotCurrent)
		}
		if !evidence.Target.current() {
			row.Reasons = append(row.Reasons, ReasonTargetNotCurrent)
		}
		row.Pairing = pairing(len(r), len(t), ref.lacks(kind), tgt.lacks(kind))
		if row.Pairing == PairingNotComparable {
			// Only the side without the workload has to prove anything.
			if len(r) == 0 {
				row.addNamespaceReason(ref.existence, ReasonReferenceNamespaceNotFound, ReasonReferenceNamespaceUnverified)
			} else {
				row.addNamespaceReason(tgt.existence, ReasonTargetNamespaceNotFound, ReasonTargetNamespaceUnverified)
			}
		}
		if row.Pairing == PairingAmbiguous {
			// Nothing tells which candidate is meant, so none is described.
			row.Reasons = append(row.Reasons, ReasonDuplicateIdentity)
			row.Health.Status = HealthUnknown
			rows = append(rows, row)
			return
		}
		var refOne, tgtOne *workload
		if len(r) > 0 {
			refOne = r[0]
		}
		if len(t) > 0 {
			tgtOne = t[0]
		}
		row.Health = compareHealth(refOne, tgtOne, evidence)
		if row.Pairing == PairingPaired {
			compareConfiguration(&row, refOne, tgtOne, ref, tgt)
		}
		rows = append(rows, row)
	})
	return rows
}

func (w *Workload) addNamespaceReason(state NamespaceState, notFound, unverified Reason) {
	switch state {
	case NamespaceNotFound:
		w.Reasons = append(w.Reasons, notFound)
	case NamespaceUnverified:
		w.Reasons = append(w.Reasons, unverified)
	}
}

// pairing decides what two candidate counts of one identity mean. One side
// lacking the workload is only a finding when that side can prove it.
func pairing(ref, tgt int, refLacks, tgtLacks bool) Pairing {
	switch {
	case ref > 1 || tgt > 1:
		return PairingAmbiguous
	case ref == 1 && tgt == 1:
		return PairingPaired
	case ref == 1 && tgtLacks:
		return PairingReferenceOnly
	case tgt == 1 && refLacks:
		return PairingTargetOnly
	}
	return PairingNotComparable
}

func compareConfiguration(row *Workload, ref, tgt *workload, refInv, tgtInv inventory) {
	c := comparer{row: row}
	if row.Kind.scalable() {
		c.scaling(refInv.scaling(row.Kind, ref), tgtInv.scaling(row.Kind, tgt))
	}
	c.strategy(ref, tgt)
	c.podTemplate(ref.template, tgt.template)
	c.finish()
}
