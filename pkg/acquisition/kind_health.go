package acquisition

import "github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"

// This file derives each resource kind's own availability, so a consumer
// that needs one kind (workload comparison) does not depend on all of them
// being healthy. It reads the failure marks and contact state health.go and
// liveness.go already keep, plus two facts the aggregate state does not use.
//
//   - loaded: the kind's complete initial list has been copied into
//     ClusterState. HasSynced alone says it reached the informer cache, which
//     happens before the event handlers copy it.
//   - recovering: the kind's watch works again or is about to be renewed
//     after an interruption, but what it missed may still be on its way
//     (recovery_proof.go). A kind whose WATCH requests fail, but not yet for
//     long enough to degrade it (liveness.go), reads the same: changes may be
//     missing, and a recovery follows.
//
// The result is stamped into ClusterSnapshot with the inventory it
// describes. Reading a runtime's health before and after taking a snapshot
// would not be equivalent: a kind can fail and recover between publications.

// inventoryStored is called after kind's informer cache was copied into
// ClusterState. complete says the informer had finished its initial list
// before the copy was taken.
func (r *Runtime) inventoryStored(kind clusterstate.ResourceKind, complete bool) {
	if !complete {
		return
	}
	r.healthMu.Lock()
	if r.loaded[kind] {
		r.healthMu.Unlock()
		return
	}
	r.loaded[kind] = true
	changed := r.refreshKindsLocked()
	r.healthMu.Unlock()
	if changed {
		r.state.PublishQuietly()
	}
}

// confirmEmpty marks kind loaded when its initial list was empty: no object
// means no event, so no handler ever stores it. A non-empty list is left to
// the handlers, whose last initial event sees the informer synced.
//
// It does not touch ClusterState's inventory or ResourceState. Analyzers
// read a missing ResourceState as "nothing observed", and that stays as is.
func (r *Runtime) confirmEmpty(kind clusterstate.ResourceKind) {
	informer := r.informers[kind]
	if informer != nil && informer.HasSynced() && len(informer.GetStore().ListKeys()) == 0 {
		r.inventoryStored(kind, true)
	}
}

// refreshKindsLocked records every kind's derived availability and reports
// whether any changed. healthMu must be held, so transitions reach
// ClusterState in the order they happened.
func (r *Runtime) refreshKindsLocked() (changed bool) {
	for kind := range r.syncs {
		availability, failure := r.availabilityLocked(kind)
		if r.state.SetKindHealth(kind, availability, failure) {
			changed = true
		}
	}
	return changed
}

func (r *Runtime) availabilityLocked(kind clusterstate.ResourceKind) (clusterstate.Availability, Failure) {
	failure, failing := r.degradedKinds[kind]
	if r.contactFailure != FailureNone && (!failing || failure == FailureUnknown) {
		// Lost contact covers every kind and names a better cause than the
		// generic mark it left on each.
		failure, failing = r.contactFailure, true
	}
	_, recovering := r.recovering[kind]
	_, watchFailing := r.watchFailing[kind]
	switch {
	case failing && r.loaded[kind]:
		return clusterstate.AvailabilityStale, failure
	case failing:
		return clusterstate.AvailabilityUnavailable, failure
	case !r.loaded[kind]:
		return clusterstate.AvailabilityPending, FailureNone
	case recovering || watchFailing:
		return clusterstate.AvailabilityRecovering, FailureNone
	default:
		return clusterstate.AvailabilityCurrent, FailureNone
	}
}

// healthChange is what one health transition changed.
type healthChange struct {
	aggregate bool // the acquisition state analyzers depend on
	kinds     bool // only some kind's own availability
}

// publishChange publishes a health transition: with a signal when the
// aggregate state changed, quietly when only a kind's availability did, and
// not at all otherwise. Call it without healthMu.
func (r *Runtime) publishChange(c healthChange) {
	switch {
	case c.aggregate:
		r.state.Publish()
	case c.kinds:
		r.state.PublishQuietly()
	}
}
