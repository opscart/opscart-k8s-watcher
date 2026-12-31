package acquisition

import (
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/cache"
)

// registerResourceInformers wires the 16 required resources of the Phase 0
// final resource set and the auxiliary DaemonSets to this runtime's
// ClusterState. Each is explicit — no reflection or generic resource
// plumbing — because this is a small, fixed, known set, and explicit code
// stays reviewable as informer-specific quirks (API group/version, the one
// filtered exception) inevitably show up.
func (r *Runtime) registerResourceInformers() {
	r.registerNodes()
	r.registerPods()
	r.registerNamespaces()
	r.registerPersistentVolumeClaims()
	r.registerPersistentVolumes()
	r.registerDeployments()
	r.registerStatefulSets()
	r.registerReplicaSets()
	r.registerServices()
	r.registerIngresses()
	r.registerNetworkPolicies()
	r.registerJobs()
	r.registerCronJobs()
	r.registerHorizontalPodAutoscalers()
	r.registerEndpointSlices()
	r.registerPodWarningEvents()
	r.registerDaemonSets()
}

// trackResource registers informer as required: initial sync waits for it
// and its failures degrade the cluster.
func (r *Runtime) trackResource(kind clusterstate.ResourceKind, informer cache.SharedIndexInformer, read readFunc) {
	r.synced = append(r.synced, informer.HasSynced)
	r.wireInformer(kind, informer, read)
}

// trackAuxiliary registers informer for evidence no analyzer depends on. It
// shares the factory, lifecycle and retry behavior of the required kinds,
// but a failure shows only in the kind's own KindHealth.
func (r *Runtime) trackAuxiliary(kind clusterstate.ResourceKind, informer cache.SharedIndexInformer, read readFunc) {
	r.auxiliary[kind] = true
	r.wireInformer(kind, informer, read)
}

// readFunc lists one kind's informer cache, with only that kind's field set.
type readFunc func() clusterstate.ClusterResources

// wireInformer copies kind's cache into ClusterState on every Add/Update/
// Delete, and wires kind's watch-health signal (see health.go) so a LIST
// failure for this one kind is visible without affecting the others.
//
// It intentionally does not inspect the event's object: every handler
// relists its resource kind's own local cache rather than applying the
// specific add/update/delete, so there is no cache.DeletedFinalStateUnknown
// tombstone handling to get wrong — the Lister already holds the
// authoritative current set.
func (r *Runtime) wireInformer(kind clusterstate.ResourceKind, informer cache.SharedIndexInformer, read readFunc) {
	r.informers[kind] = informer
	r.state.SetKindHealth(kind, clusterstate.AvailabilityPending, FailureNone)

	// Event handlers, watchEstablished and recovery proofs all copy the
	// cache. Listing it and storing the result must be one step, or the
	// slower of two copies could put an older inventory back.
	var mu sync.Mutex
	stored := false
	store := func() {
		mu.Lock()
		// Both checks come before the read, so the inventory stored is at
		// least as complete as what they saw.
		complete := informer.HasSynced()
		rec := r.caughtUp(kind, informer.GetStore())
		r.syncResource(kind, informer, read())
		stored = true
		mu.Unlock()
		r.inventoryStored(kind, complete)
		r.settle(kind, rec)
	}
	r.syncs[kind] = store
	r.refresh[kind] = func() {
		mu.Lock()
		rec := r.caughtUp(kind, informer.GetStore())
		switch {
		case rec == nil:
		case stored:
			// Quiet and without a new ResourceState: if this copy holds
			// anything new, its event handler is still due and signals it.
			r.state.Update(read())
		case len(informer.GetStore().ListKeys()) > 0:
			rec = nil // nothing stored yet; the pending handler settles it
		}
		mu.Unlock()
		r.settle(kind, rec)
	}
	// A delivered event is contact evidence (liveness.go), so busy clusters
	// need no probes. It is not recovery evidence: see syncResource.
	observed := func() {
		if !r.auxiliary[kind] {
			r.noteContact()
		}
		store()
	}
	_, _ = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { observed() },
		UpdateFunc: func(any, any) { observed() },
		DeleteFunc: func(any) { observed() },
	})
	// Only errors if called after the informer has started; registration
	// always runs during NewRuntime, before Start, so this cannot fail in
	// practice.
	_ = informer.SetWatchErrorHandler(r.watchErrorHandler(kind))
}

// nonNil turns a nil slice into an empty, non-nil one and passes a non-nil
// slice through unchanged.
//
// A Lister's List returns nil — not an empty slice — when a resource
// kind's cache currently holds zero objects (see cache.ListAll: its named
// return starts nil and is only ever appended to). ClusterResources uses
// that same nil to mean "this kind was not part of this update" (see its
// doc comment and mergeClusterResources). Without this conversion, a
// delete that empties a kind's cache would produce a nil Lister result
// indistinguishable from "untouched," and the last object would never be
// cleared from ClusterState. Every registerX sync closure below must route
// its Lister result through this before handing it to ClusterResources.
func nonNil[T any](items []*T) []*T {
	if items == nil {
		return []*T{}
	}
	return items
}

// syncResource pushes one resource kind's current observed set into
// ClusterState: update, record fresh acquisition metadata for that kind,
// and publish a new generation. resources must have only kind's own field
// populated (see ClusterResources' nil-means-unset convention) so this
// never touches the other kinds. An auxiliary kind publishes quietly, so its
// changes never cause an analysis pass.
//
// Metadata is populated only from what client-go actually exposes per
// informer, nothing fabricated:
//   - Synced comes from informer.HasSynced().
//   - ObservedAt is wall-clock time.Now() when this runtime recorded the
//     update — client-go exposes no per-kind "last observed" timestamp of
//     its own.
//   - ResourceVersion comes from informer.LastSyncResourceVersion(), the
//     reflector's own last-synced resourceVersion for this one kind. This
//     is never combined across kinds into one global resourceVersion —
//     Kubernetes has no such thing (docs/08 §8).
func (r *Runtime) syncResource(kind clusterstate.ResourceKind, informer cache.SharedIndexInformer, resources clusterstate.ClusterResources) {
	r.state.Update(resources)
	r.state.SetResourceState(kind, clusterstate.ResourceState{
		Synced:          informer.HasSynced(),
		ObservedAt:      time.Now(),
		ResourceVersion: informer.LastSyncResourceVersion(),
	})
	// An event is deliberately not recovery evidence: it may be backlog
	// from before a failed LIST. Recovery comes only from watchEstablished
	// (health.go).
	if r.auxiliary[kind] {
		r.state.PublishQuietly()
		return
	}
	r.state.Publish()
}

func (r *Runtime) registerNodes() {
	informer := r.factory.Core().V1().Nodes()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Nodes: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceNodes, informer.Informer(), read)
}

func (r *Runtime) registerPods() {
	informer := r.factory.Core().V1().Pods()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Pods: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourcePods, informer.Informer(), read)
}

func (r *Runtime) registerNamespaces() {
	informer := r.factory.Core().V1().Namespaces()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Namespaces: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceNamespaces, informer.Informer(), read)
}

func (r *Runtime) registerPersistentVolumeClaims() {
	informer := r.factory.Core().V1().PersistentVolumeClaims()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{PersistentVolumeClaims: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourcePersistentVolumeClaims, informer.Informer(), read)
}

func (r *Runtime) registerPersistentVolumes() {
	informer := r.factory.Core().V1().PersistentVolumes()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{PersistentVolumes: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourcePersistentVolumes, informer.Informer(), read)
}

func (r *Runtime) registerDeployments() {
	informer := r.factory.Apps().V1().Deployments()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Deployments: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceDeployments, informer.Informer(), read)
}

func (r *Runtime) registerStatefulSets() {
	informer := r.factory.Apps().V1().StatefulSets()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{StatefulSets: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceStatefulSets, informer.Informer(), read)
}

func (r *Runtime) registerReplicaSets() {
	informer := r.factory.Apps().V1().ReplicaSets()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{ReplicaSets: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceReplicaSets, informer.Informer(), read)
}

func (r *Runtime) registerServices() {
	informer := r.factory.Core().V1().Services()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Services: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceServices, informer.Informer(), read)
}

func (r *Runtime) registerIngresses() {
	informer := r.factory.Networking().V1().Ingresses()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Ingresses: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceIngresses, informer.Informer(), read)
}

func (r *Runtime) registerNetworkPolicies() {
	informer := r.factory.Networking().V1().NetworkPolicies()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{NetworkPolicies: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceNetworkPolicies, informer.Informer(), read)
}

func (r *Runtime) registerJobs() {
	informer := r.factory.Batch().V1().Jobs()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{Jobs: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceJobs, informer.Informer(), read)
}

func (r *Runtime) registerCronJobs() {
	informer := r.factory.Batch().V1().CronJobs()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{CronJobs: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceCronJobs, informer.Informer(), read)
}

func (r *Runtime) registerHorizontalPodAutoscalers() {
	informer := r.factory.Autoscaling().V2().HorizontalPodAutoscalers()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{HorizontalPodAutoscalers: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceHorizontalPodAutoscalers, informer.Informer(), read)
}

func (r *Runtime) registerEndpointSlices() {
	informer := r.factory.Discovery().V1().EndpointSlices()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{EndpointSlices: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourceEndpointSlices, informer.Informer(), read)
}

// registerPodWarningEvents is the one filtered exception: it registers
// against eventFactory (see Runtime's doc comment), whose ListOptions are
// already tweaked to podWarningEventFieldSelector, so this Lister's cache
// only ever contains Warning events involving a Pod.
func (r *Runtime) registerPodWarningEvents() {
	informer := r.eventFactory.Core().V1().Events()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{PodWarningEvents: nonNil(items)}
	}
	r.trackResource(clusterstate.ResourcePodWarningEvents, informer.Informer(), read)
}

// registerDaemonSets collects DaemonSets for workload comparison. They are
// auxiliary: a configured identity may lack permission for them, and that
// must not cost the cluster its existing analysis.
func (r *Runtime) registerDaemonSets() {
	informer := r.factory.Apps().V1().DaemonSets()
	read := func() clusterstate.ClusterResources {
		items, _ := informer.Lister().List(labels.Everything())
		return clusterstate.ClusterResources{DaemonSets: nonNil(items)}
	}
	r.trackAuxiliary(clusterstate.ResourceDaemonSets, informer.Informer(), read)
}
