package compare

import "github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"

// NamespaceState says whether a side's namespace is known to exist. The
// Namespaces entry of Result.Evidence says why it is unverified.
type NamespaceState string

const (
	// NamespaceExists: the current namespace inventory lists it, or a current
	// workload inventory holds an object in it. The second is enough for an
	// identity that may not list namespaces.
	NamespaceExists NamespaceState = "exists"
	// NamespaceNotFound: the current namespace inventory does not list it.
	NamespaceNotFound NamespaceState = "not-found"
	// NamespaceUnverified: the namespace inventory is not current, or it
	// disagrees with a workload inventory. The kinds are watched separately,
	// so that happens for a moment when a namespace is created or deleted.
	NamespaceUnverified NamespaceState = "unverified"
)

func (i inventory) namespaceState() NamespaceState {
	occupied := false
	for _, kind := range Kinds() {
		occupied = occupied || (len(i.workloads[kind]) > 0 && i.health(kind.resource()).Current())
	}
	if !i.health(clusterstate.ResourceNamespaces).Current() {
		if occupied {
			return NamespaceExists
		}
		return NamespaceUnverified
	}
	for _, ns := range i.resources.Namespaces {
		if ns != nil && ns.Name == i.namespace {
			return NamespaceExists
		}
	}
	if occupied {
		return NamespaceUnverified
	}
	return NamespaceNotFound
}

// lacks reports whether a workload of kind that is not in the inventory is
// known to be missing. That takes a current inventory of the kind, because
// every other state can miss an object the cluster has, and a namespace that
// exists: in a mistyped one everything would be missing.
func (i inventory) lacks(kind Kind) bool {
	return i.health(kind.resource()).Current() && i.existence == NamespaceExists
}

func (i inventory) scope(side Side, kinds []Kind) Scope {
	s := Scope{Cluster: side.Cluster, Namespace: side.Namespace, NamespaceState: i.existence}
	count := 0
	for _, kind := range kinds {
		if !i.health(kind.resource()).Current() {
			return s
		}
		count += len(i.workloads[kind])
	}
	s.WorkloadCount = &count
	return s
}
