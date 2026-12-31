package acquisition

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
)

// This file gives the runtime its evidence of current API contact.
//
// Informer health alone cannot detect every outage. In the pinned client-go
// (v0.29), when an established WATCH drops and re-WATCH is refused, the
// reflector retries inside Reflector.watch indefinitely
// (isWatchErrorRetriable). It never returns to ListAndWatch, so the
// registered WatchErrorHandler never fires. A request that hangs fails
// silently too: the reflector's LIST has no timeout, and a WATCH that
// delivers nothing reports nothing until its 5–10 minute timeout. Either
// way the caches keep serving their last contents while acquisition reads
// HEALTHY.
//
// Contact evidence is any successful WATCH, any delivered resource event, or
// a successful lightweight probe (GET /version through the cluster's own
// authenticated client). A probe is sent only when no other evidence has
// arrived for a full verification interval, so a busy cluster sends none.
// When evidence has been absent for longer than StaleAfter and a probe
// fails, every resource kind is marked degraded. Each kind then recovers
// only through its own watchEstablished evidence (health.go). A successful
// probe clears the contact failure, but it never restores a kind by itself.
//
// One kind can also fail alone while the API and the other kinds stay
// healthy: its re-WATCH may be throttled (429) or refused, which client-go
// retries without reporting. The evidence client therefore records every
// failed WATCH call (watch_evidence.go). The kind's own availability stops
// being current with the first one. The aggregate state tolerates a brief
// run: a kind whose WATCH has kept failing, with no success in between, for
// longer than StaleAfter is marked degraded at the next check. Only that
// kind's own successful WATCH clears it.
//
// Known limitations:
//
// client-go's REST client repeats some failed WATCH requests itself, up to 10
// times, before it returns: a 429 or 5xx with a Retry-After header after the
// delay the server asked for, and a reset or timed-out connection after one
// second. Until it returns, the kind stays current: about 10 seconds with a
// delay of one second, longer when the server asks for more or attempts time
// out.
//
// A WATCH stream that stays open but silently stops delivering events
// produces no evidence at all. Nothing fails, so neither mechanism can tell
// it from a quiet resource kind. That kind's data stays as fresh as its last
// event until client-go ends the watch at its timeout (5–10 minutes,
// randomized per watch) and re-WATCHes. If that re-WATCH fails, the failure
// is detected as above. A stall that affects the whole connection (a
// black-holed path, a hung API server) is still caught, because the probe
// shares the connection or the path. With HTTP/2, client-go's connection
// health check (30s idle read + 15s ping) also closes a dead connection,
// which ends its watches.

const (
	defaultVerifyInterval = 15 * time.Second
	defaultProbeTimeout   = 10 * time.Second
	defaultContactStale   = 30 * time.Second
	// verifyJitter spreads probes for many clusters so they do not fire in
	// lockstep.
	verifyJitter = 0.1
)

// errNoDiscovery reports a client with no discovery interface, which cannot
// confirm contact. It is treated as a failed probe, never as success.
var errNoDiscovery = errors.New("client has no discovery interface")

// Liveness configures connectivity verification. Zero fields use the
// defaults above.
type Liveness struct {
	// Interval is how often contact evidence is checked.
	Interval time.Duration
	// Timeout bounds one probe request.
	Timeout time.Duration
	// StaleAfter is how long evidence may be absent before a failed probe
	// marks the cluster untrustworthy. It exceeds Interval, so in a quiet
	// cluster one transient probe failure is tolerated.
	StaleAfter time.Duration
}

func (l Liveness) withDefaults() Liveness {
	if l.Interval <= 0 {
		l.Interval = defaultVerifyInterval
	}
	if l.Timeout <= 0 {
		l.Timeout = defaultProbeTimeout
	}
	if l.StaleAfter <= 0 {
		l.StaleAfter = defaultContactStale
	}
	return l
}

// DetectionBound is the longest an outage can go without changing the
// aggregate state. For lost contact it is measured from the last contact
// evidence. For one kind's failing WATCH it is measured from that kind's first
// failed call, which client-go makes immediately after its watch drops. Both
// are checked by the same verifier ticks, so one bound covers both. A check
// follows the previous one's end by at most one jittered interval, and a probe
// fails within Timeout. The outage is reported by the first failed probe that
// finds evidence older than StaleAfter. A failure seen earlier than that is
// tolerated, and the next check reports it:
//
//	max(StaleAfter, Interval+Timeout) + Interval×(1+jitter) + Timeout
//
// The defaults give 30s + 16.5s + 10s = 56.5s.
func (l Liveness) DetectionBound() time.Duration {
	l = l.withDefaults()
	return max(l.StaleAfter, l.Interval+l.Timeout) + jittered(l.Interval) + l.Timeout
}

func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (1 + verifyJitter))
}

// SetLiveness overrides the verification timing. Call it before Start.
func (r *Runtime) SetLiveness(l Liveness) {
	r.liveness = l.withDefaults()
}

// LastContact is the most recent contact evidence, or zero if there has been
// none. Analysis of cached data never advances it.
func (r *Runtime) LastContact() time.Time {
	if ns := r.lastContact.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (r *Runtime) noteContact() {
	r.lastContact.Store(time.Now().UnixNano())
}

// versionProbe returns a bounded GET /version through client's own transport
// and credentials. /version needs no RBAC grant beyond the default discovery
// roles, and a rejected credential still returns 401 there. Fake clientsets
// have no REST client; their ServerVersion answers locally.
func versionProbe(client kubernetes.Interface) func(context.Context) error {
	d := client.Discovery()
	if d == nil {
		return func(context.Context) error { return errNoDiscovery }
	}
	if rc := d.RESTClient(); rc != nil {
		return func(ctx context.Context) error {
			return rc.Get().AbsPath("/version").Do(ctx).Error()
		}
	}
	return func(context.Context) error {
		_, err := d.ServerVersion()
		return err
	}
}

// runVerifier checks contact one jittered interval after the previous check
// ends, until ctx ends. It is the runtime's only verification worker: Start
// launches it exactly once. The first check waits one interval, because
// startup LIST and WATCH requests supply their own evidence.
func (r *Runtime) runVerifier(ctx context.Context) {
	defer close(r.verifierDone)
	next := wait.Jitter(r.liveness.Interval, verifyJitter)
	r.verification.schedule(time.Now().Add(next))
	timer := time.NewTimer(next)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			r.verification.schedule(time.Time{})
			return
		case <-timer.C:
		}
		r.verify(ctx)
		next = wait.Jitter(r.liveness.Interval, verifyJitter)
		r.verification.schedule(time.Now().Add(next))
		timer.Reset(next)
	}
}

// watchFailure is one kind's run of failed WATCH calls.
type watchFailure struct {
	since   time.Time
	failure Failure
}

// watchResult receives every WATCH outcome from the evidence client. A failed
// call ends the kind's own currency at once, without a signal; the aggregate
// state waits for expireWatchFailures.
func (r *Runtime) watchResult(kind clusterstate.ResourceKind, err error) {
	if err == nil {
		r.watchEstablished(kind)
		return
	}
	if errors.Is(err, errStreamInterrupted) {
		r.watchInterrupted(kind)
		return
	}
	r.healthMu.Lock()
	wf, failing := r.watchFailing[kind]
	if !failing {
		wf.since = time.Now()
	}
	wf.failure = ClassifyFailure(err)
	r.watchFailing[kind] = wf
	changed := r.refreshKindsLocked()
	r.healthMu.Unlock()
	if changed {
		r.state.PublishQuietly()
	}
}

// watchInterrupted makes a kind prove that it caught up after its watch
// stream was interrupted. It is no failure mark, so the aggregate state stays
// as it is: client-go is about to read the kind again.
func (r *Runtime) watchInterrupted(kind clusterstate.ResourceKind) {
	r.healthMu.Lock()
	rec := r.newRecovery()
	rec.awaitingWatch = true
	r.recovering[kind] = rec
	changed := r.refreshKindsLocked()
	r.healthMu.Unlock()
	if changed {
		r.state.PublishQuietly()
	}
}

// expireWatchFailures degrades each kind whose WATCH has failed without a
// success for longer than StaleAfter. A shorter run is a transient that
// client-go's own retry is expected to clear. A kind already degraded keeps
// its more specific category; the generic one from lost contact is replaced.
func (r *Runtime) expireWatchFailures() {
	var expired []clusterstate.ResourceKind
	r.healthMu.Lock()
	for kind, wf := range r.watchFailing {
		if time.Since(wf.since) < r.liveness.StaleAfter {
			continue
		}
		current, degraded := r.degradedKinds[kind]
		if !degraded {
			expired = append(expired, kind)
		}
		if !degraded || current == FailureUnknown {
			r.degradedKinds[kind] = wf.failure
		}
	}
	changed := r.recomputeLocked()
	r.healthMu.Unlock()
	for _, kind := range expired {
		log.Printf("[%s] acquisition: %s watch failing for over %s; its data is untrustworthy until it re-establishes",
			r.clusterID, kind, r.liveness.StaleAfter)
	}
	r.publishChange(changed)
}

// verify runs one check: it expires failing watches, then probes only when
// recent contact evidence is missing. Once contact is confirmed it starts
// the proof recovering kinds are waiting for (recovery_proof.go).
func (r *Runtime) verify(ctx context.Context) {
	r.expireWatchFailures()
	if time.Since(r.LastContact()) < r.liveness.Interval {
		r.setContactFailure(FailureNone)
		r.proveRecoveries(ctx)
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, r.liveness.Timeout)
	err := r.probe(probeCtx)
	cancel()
	if ctx.Err() != nil {
		return // shutting down: the probe proves nothing either way
	}
	r.verification.record(err)
	if err == nil {
		r.noteContact()
		r.setContactFailure(FailureNone)
		r.proveRecoveries(ctx)
		return
	}
	if time.Since(r.LastContact()) < r.liveness.StaleAfter {
		return // tolerate a transient failure while evidence is recent
	}
	r.setContactFailure(ClassifyFailure(err))
}

// setContactFailure records the contact state and publishes when that changes
// the aggregate acquisition state. When contact is lost, every kind not
// already degraded is marked degraded, so restored contact alone cannot make
// a kind trustworthy again. A kind that kept its own, more specific failure
// keeps it.
func (r *Runtime) setContactFailure(f Failure) {
	r.healthMu.Lock()
	prev := r.contactFailure
	r.contactFailure = f
	if prev == FailureNone && f != FailureNone {
		for kind := range r.syncs {
			if _, degraded := r.degradedKinds[kind]; !degraded {
				r.degradedKinds[kind] = FailureUnknown
			}
		}
	}
	changed := r.recomputeLocked()
	r.healthMu.Unlock()

	switch {
	case prev == f:
	case f == FailureNone:
		log.Printf("[%s] acquisition: API contact restored; resource kinds recover as their watches re-establish",
			r.clusterID)
	default:
		log.Printf("[%s] acquisition: API contact lost (%s); serving last known data as untrustworthy", r.clusterID, f)
	}
	r.publishChange(changed)
}
