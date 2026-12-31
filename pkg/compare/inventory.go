package compare

import (
	"cmp"
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// workload is one snapshot object. Exactly one kind pointer is set. Every
// pointer leads into the snapshot and is read-only.
type workload struct {
	name        string
	template    *corev1.PodSpec
	deployment  *appsv1.Deployment
	statefulSet *appsv1.StatefulSet
	daemonSet   *appsv1.DaemonSet
}

// inventory is one side's view of its namespace.
type inventory struct {
	namespace string
	existence NamespaceState
	snapshot  *clusterstate.ClusterSnapshot
	resources clusterstate.ClusterResources
	workloads map[Kind][]workload
	hpas      map[hpaTarget]hpaCount
}

func loadInventory(side Side) inventory {
	if side.Snapshot == nil {
		return inventory{namespace: side.Namespace, existence: NamespaceUnverified}
	}
	return newInventory(side, side.Snapshot.Resources())
}

func newInventory(side Side, resources clusterstate.ClusterResources) inventory {
	i := inventory{
		namespace: side.Namespace,
		snapshot:  side.Snapshot,
		resources: resources,
		workloads: make(map[Kind][]workload),
		hpas:      indexHPAs(side.Namespace, resources.HorizontalPodAutoscalers),
	}
	for _, kind := range Kinds() {
		i.workloads[kind] = i.load(kind)
	}
	i.existence = i.namespaceState()
	return i
}

func (i inventory) health(kind clusterstate.ResourceKind) clusterstate.KindHealth {
	if i.snapshot == nil {
		return clusterstate.KindHealth{Availability: AvailabilityNoSnapshot}
	}
	return i.snapshot.KindHealth(kind)
}

// load returns the namespace's objects of kind. Without a complete
// inventory it returns none: a list that is still loading holds some objects
// and gives no sign of the others.
func (i inventory) load(kind Kind) []workload {
	if !i.health(kind.resource()).HasInventory() {
		return nil
	}
	var out []workload
	switch kind {
	case Deployment:
		for _, d := range i.resources.Deployments {
			if d != nil && d.Namespace == i.namespace {
				out = append(out, workload{name: d.Name, template: &d.Spec.Template.Spec, deployment: d})
			}
		}
	case StatefulSet:
		for _, s := range i.resources.StatefulSets {
			if s != nil && s.Namespace == i.namespace {
				out = append(out, workload{name: s.Name, template: &s.Spec.Template.Spec, statefulSet: s})
			}
		}
	case DaemonSet:
		for _, d := range i.resources.DaemonSets {
			if d != nil && d.Namespace == i.namespace {
				out = append(out, workload{name: d.Name, template: &d.Spec.Template.Spec, daemonSet: d})
			}
		}
	}
	return out
}

func evidenceFor(kind clusterstate.ResourceKind, ref, tgt inventory) Evidence {
	r, t := ref.health(kind), tgt.health(kind)
	e := Evidence{Resource: kind, Completeness: CompletenessPartial, Reference: SideEvidence(r), Target: SideEvidence(t)}
	switch {
	case !r.HasInventory() || !t.HasInventory():
		e.Completeness = CompletenessNone
	case r.Current() && t.Current():
		e.Completeness = CompletenessComplete
	}
	return e
}

// match groups the items of two lists by key and visits every key once, in
// key order. Duplicates stay together, in list order, so the caller decides
// what they mean. The result does not depend on the order of the lists
// except within one key.
func match[T any](ref, tgt []T, key func(*T) string, visit func(key string, ref, tgt []*T)) {
	if len(ref)+len(tgt) == 0 {
		return
	}
	type entry struct {
		key    string
		target bool
		item   *T
	}
	entries := make([]entry, 0, len(ref)+len(tgt))
	for i := range ref {
		entries = append(entries, entry{key(&ref[i]), false, &ref[i]})
	}
	for i := range tgt {
		entries = append(entries, entry{key(&tgt[i]), true, &tgt[i]})
	}
	// Stable, so the reference items of a key stay before its target items.
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(a.key, b.key) })
	items := make([]*T, len(entries))
	for i, e := range entries {
		items[i] = e.item
	}
	for start := 0; start < len(entries); {
		mid := start
		for mid < len(entries) && entries[mid].key == entries[start].key && !entries[mid].target {
			mid++
		}
		end := mid
		for end < len(entries) && entries[end].key == entries[start].key {
			end++
		}
		visit(entries[start].key, items[start:mid], items[mid:end])
		start = end
	}
}

// commonOrder returns what ref and tgt share, in each one's own order. Items
// must be unique within a list.
func commonOrder[K comparable](ref, tgt []K) (inRef, inTgt []K) {
	keep := func(list, other []K) []K {
		in := make(map[K]bool, len(other))
		for _, k := range other {
			in[k] = true
		}
		var out []K
		for _, k := range list {
			if in[k] {
				out = append(out, k)
			}
		}
		return out
	}
	return keep(ref, tgt), keep(tgt, ref)
}
