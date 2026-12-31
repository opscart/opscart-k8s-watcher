package acquisition

import (
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/client-go/tools/cache"
)

// watchErrorHandler returns the client-go WatchErrorHandler registered for
// kind's informer (see trackResource).
//
// It fires only when the reflector's LIST itself fails — not on ordinary
// watch disconnects. client-go's watch loop (tools/cache/reflector.go)
// swallows routine closures (server-enforced watch timeouts, io.EOF,
// resourceVersion-expired) internally and always returns nil from
// ListAndWatch in those cases, which silently triggers a fresh relist on
// the next iteration of Reflector.Run's retry loop; none of that reaches
// this handler. WatchErrorHandler is invoked only when ListAndWatch itself
// returns a non-nil error — in practice, the initial LIST (or a
// post-disconnect relist) could not complete at all: the API server was
// unreachable, or the request was rejected. That is a genuine, specific
// "this resource kind's acquisition just failed" signal, not routine watch
// churn, so no further filtering by error type is needed.
//
// It is not a complete outage signal. A refused re-WATCH after an
// established watch drops is retried inside the reflector's watch loop and
// never reaches this handler, and a hung request reaches it late or never.
// Contact verification (liveness.go) covers those outages.
//
// This only records the failure for ClusterState; the retry itself (with
// backoff) remains entirely client-go's responsibility via
// wait.BackoffUntil in Reflector.Run — nothing here waits, retries, or
// re-lists.
func (r *Runtime) watchErrorHandler(kind clusterstate.ResourceKind) cache.WatchErrorHandler {
	return func(_ *cache.Reflector, err error) {
		r.markFailure(kind, ClassifyFailure(err))
	}
}

// markDegraded records that kind's most recent LIST attempt failed and
// recomputes the cluster's aggregate acquisition state. Unlike a resource
// update, a health transition is significant on its own — it publishes
// immediately when it actually changes the aggregate state, rather than
// waiting for the next resource event.
func (r *Runtime) markDegraded(kind clusterstate.ResourceKind) {
	r.markFailure(kind, FailureUnknown)
}

// markFailure is markDegraded with the sanitized failure category.
func (r *Runtime) markFailure(kind clusterstate.ResourceKind, failure Failure) {
	r.healthMu.Lock()
	r.degradedKinds[kind] = failure
	changed := r.recomputeLocked()
	r.healthMu.Unlock()
	r.publishChange(changed)
}

// markRecovered clears kind's degraded mark and recomputes aggregate state.
// Callers must hold positive evidence of recovery: see watchEstablished.
func (r *Runtime) markRecovered(kind clusterstate.ResourceKind) {
	r.healthMu.Lock()
	if _, degraded := r.degradedKinds[kind]; degraded {
		r.recovering[kind] = r.newRecovery()
	}
	delete(r.degradedKinds, kind)
	changed := r.recomputeLocked()
	r.healthMu.Unlock()
	r.publishChange(changed)
}

// watchEstablished is called when the API server accepted a WATCH for kind
// (see watch_evidence.go). client-go LISTs, applies the result to the
// informer store and only then WATCHes, so this is positive evidence that
// kind's latest LIST succeeded — even when it returned nothing new, which
// delivers no event-handler callback.
//
// For a degraded kind it first copies the informer cache into ClusterState,
// so recovered data is in place before trustworthy state is published, and
// only then clears the mark. Relist deltas the informer has not finished
// applying publish through the normal handlers afterward; until then the
// snapshot holds the pre-failure cache, which can only delay a resolution,
// never cause one. It could make a comparison wrong, so the kind's own
// availability stays recovering until a LIST proves it caught up
// (recovery_proof.go). The same holds after a failed WATCH that was too brief
// to degrade the kind, and after an interrupted stream (watchInterrupted):
// the backlog is just as undelivered. A kind that is neither degraded nor
// still loading is left alone, so routine watch renewals cost a few map
// lookups.
func (r *Runtime) watchEstablished(kind clusterstate.ResourceKind) {
	if !r.auxiliary[kind] {
		r.noteContact()
	}
	r.healthMu.Lock()
	changed := false
	_, failed := r.watchFailing[kind]
	if rec := r.recovering[kind]; failed || (rec != nil && rec.awaitingWatch) {
		delete(r.watchFailing, kind)
		r.recovering[kind] = r.newRecovery()
		changed = r.refreshKindsLocked()
	}
	_, degraded := r.degradedKinds[kind]
	loaded := r.loaded[kind]
	r.healthMu.Unlock()
	if !degraded {
		if changed {
			r.state.PublishQuietly()
		}
		if !loaded {
			r.confirmEmpty(kind)
		}
		return
	}
	if sync := r.syncs[kind]; sync != nil {
		sync()
	}
	r.markRecovered(kind)
}

// allSynced reports whether every required informer has completed its
// initial sync, without blocking. cache.WaitForCacheSync is built for a
// one-time wait; this is called on every health recomputation, so it just
// polls each already-collected cache.InformerSynced func directly.
func (r *Runtime) allSynced() bool {
	for _, synced := range r.synced {
		if !synced() {
			return false
		}
	}
	return true
}

// recomputeHealth derives the cluster's aggregate acquisition state from
// the signals this runtime tracks — initial-sync completion, per-kind
// watch health and API contact (liveness.go) — and is the only place that sets ClusterState's
// acquisition state after Start. Funneling both WaitForSync's
// sync-completion path and markDegraded/markRecovered's watch-health path
// through here means they can never race each other into an inconsistent
// result.
//
// Precedence: not fully synced always reads RESYNCING, even if a required
// kind is also currently marked degraded. Both states are equally
// untrustworthy for lifecycle decisions (AcquisitionState.Trustworthy), so
// this is a diagnostic choice — "still starting up" is a more useful label
// than "degraded" for a kind that has simply never synced yet — not a
// correctness one.
//
// When the resulting state actually changes ClusterState's externally
// observable trustworthiness, this publishes immediately. This is what
// closes the gap WaitForSync's success path would otherwise leave open: an
// idle, fully-synced cluster whose most recent resource-triggered publish
// happened to occur while sync was still incomplete would otherwise stay
// stamped RESYNCING forever, since nothing else would ever publish again
// on an idle cluster. SetAcquisitionState's own changed result — not a
// separate cache of "the last state we published" — is what decides this,
// so a call that leaves the state unchanged (e.g. a second markDegraded
// for an already-degraded kind) correctly produces no publish.
func (r *Runtime) recomputeHealth() {
	r.healthMu.Lock()
	changed := r.recomputeLocked()
	r.healthMu.Unlock()
	r.publishChange(changed)
}

// recomputeLocked derives and records the aggregate state. healthMu must be
// held: reading degradedKinds and writing the state in one critical section
// means a concurrent markDegraded/markRecovered pair can never leave a stale
// aggregate behind. It also refreshes every kind's own availability. It
// reports what changed; the caller passes that to publishChange after
// releasing the lock.
func (r *Runtime) recomputeLocked() healthChange {
	state := clusterstate.AcquisitionHealthy
	switch {
	case !r.allSynced():
		state = clusterstate.AcquisitionResyncing
	case r.requiredDegradedLocked(), r.contactFailure != FailureNone:
		state = clusterstate.AcquisitionDegraded
	}
	return healthChange{aggregate: r.state.SetAcquisitionState(state), kinds: r.refreshKindsLocked()}
}

func (r *Runtime) requiredDegradedLocked() bool {
	for kind := range r.degradedKinds {
		if !r.auxiliary[kind] {
			return true
		}
	}
	return false
}
