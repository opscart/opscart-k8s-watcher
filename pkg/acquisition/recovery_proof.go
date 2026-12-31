package acquisition

import (
	"context"
	"strconv"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
)

// This file proves that a kind has caught up after a failure.
//
// A working API and an accepted WATCH do not prove it. client-go resumes a
// refused watch from its old resourceVersion without relisting, so missed
// changes arrive later on the stream. The server can also accept the WATCH
// and then report 410 Gone inside it, and client-go relists only after a
// backoff of up to a minute. An unchanged kind delivers nothing at all, so no
// received event, and no elapsed time, can tell "caught up" from "still
// behind".
//
// One LIST made after the recovery can. It is a consistent read (no
// resourceVersion), and only object keys and versions are kept from it, as a
// target. The kind is caught up once its informer cache holds every listed
// object at that version or newer, and nothing older than the LIST that the
// LIST no longer has. The LIST never feeds ClusterState: informers stay the
// only source of inventory.
//
// One case is not covered: an object both created and deleted during the
// failure is in neither the target nor the cache, and could still appear
// briefly if the stream stalls between those two events.

const (
	proofPageSize = 500
	proofTimeout  = time.Minute
	// maxProofWait caps the doubling delay between LIST attempts for a kind
	// that cannot be listed or keeps changing past its target.
	maxProofWait = 5 * time.Minute
)

// recovery is one kind's return from one failure. A later failure replaces
// it, so a LIST from before that failure can never settle it.
type recovery struct {
	next   time.Time     // earliest next LIST
	wait   time.Duration // current delay between attempts
	target *proofTarget  // nil until a LIST succeeds
	// awaitingWatch: no watch has been accepted since the stream was
	// interrupted. A LIST then proves nothing about what changes after it.
	awaitingWatch bool
}

// newRecovery waits one verification interval before the first LIST, so a
// flapping watch does not cause one each time.
func (r *Runtime) newRecovery() *recovery {
	return &recovery{next: time.Now().Add(r.liveness.Interval), wait: r.liveness.Interval}
}

// proofTarget is what a LIST returned: versions, never objects.
type proofTarget struct {
	revision uint64            // the LIST's own version, 0 if not numeric
	listed   map[string]bool   // every key
	awaited  map[string]string // key to version, until the cache reaches it
}

func (p *proofTarget) add(item runtime.Object) error {
	key, err := cache.MetaNamespaceKeyFunc(item)
	if err != nil {
		return err
	}
	p.listed[key] = true
	p.awaited[key] = versionOf(item)
	return nil
}

// reached reports whether store has caught up with the LIST. Each condition
// stays true once met, so it need not see the store at one instant. The
// caller serializes calls for one kind.
func (p *proofTarget) reached(store cache.Store) bool {
	for key, want := range p.awaited {
		obj, ok, err := store.GetByKey(key)
		if err != nil || !ok {
			continue
		}
		if got := versionOf(obj); got != "" && (got == want || newer(got, revisionOf(want))) {
			delete(p.awaited, key)
		}
	}
	if len(p.awaited) > 0 {
		return false
	}
	for _, obj := range store.List() {
		key, err := cache.MetaNamespaceKeyFunc(obj)
		if err != nil || (!p.listed[key] && !newer(versionOf(obj), p.revision)) {
			return false // deleted before the LIST; its removal is still due
		}
	}
	return true
}

func versionOf(obj any) string {
	accessor, err := meta.Accessor(obj)
	if err != nil {
		return ""
	}
	return accessor.GetResourceVersion()
}

// revisionOf reads a resourceVersion as the increasing number the API server
// uses within one resource kind, or 0. Versions are never compared across
// kinds. Without a number only equality counts, which can delay recovery but
// not fake it.
func revisionOf(version string) uint64 {
	n, _ := strconv.ParseUint(version, 10, 64)
	return n
}

func newer(version string, than uint64) bool {
	return than != 0 && revisionOf(version) > than
}

// proveRecoveries lists every recovering kind that is due, one at a time. It
// runs outside the verifier, so a slow LIST never delays outage detection,
// and never twice at once.
func (r *Runtime) proveRecoveries(ctx context.Context) {
	due := r.dueRecoveries(time.Now())
	if len(due) == 0 || !r.proving.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.proving.Store(false)
		for kind, rec := range due {
			if ctx.Err() != nil {
				return
			}
			r.prove(ctx, kind, rec)
		}
	}()
}

func (r *Runtime) dueRecoveries(now time.Time) map[clusterstate.ResourceKind]*recovery {
	due := make(map[clusterstate.ResourceKind]*recovery)
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	for kind, rec := range r.recovering {
		_, degraded := r.degradedKinds[kind]
		_, failing := r.watchFailing[kind]
		if !degraded && !failing && !rec.awaitingWatch && !now.Before(rec.next) {
			due[kind] = rec
		}
	}
	return due
}

func (r *Runtime) prove(ctx context.Context, kind clusterstate.ResourceKind, rec *recovery) {
	target, err := r.listTarget(ctx, kind)
	r.healthMu.Lock()
	rec.wait = min(2*rec.wait, maxProofWait)
	rec.next = time.Now().Add(rec.wait)
	if err == nil {
		rec.target = target
	}
	r.healthMu.Unlock()
	if err == nil {
		r.refresh[kind]()
	}
}

func (r *Runtime) listTarget(ctx context.Context, kind clusterstate.ResourceKind) (*proofTarget, error) {
	ctx, cancel := context.WithTimeout(ctx, proofTimeout)
	defer cancel()
	target := &proofTarget{listed: map[string]bool{}, awaited: map[string]string{}}
	options := metav1.ListOptions{Limit: proofPageSize}
	for {
		page, err := r.lists[kind](ctx, options)
		if err != nil {
			return nil, err
		}
		if err := meta.EachListItem(page, target.add); err != nil {
			return nil, err
		}
		list, err := meta.ListAccessor(page)
		if err != nil {
			return nil, err
		}
		target.revision = revisionOf(list.GetResourceVersion())
		if options.Continue = list.GetContinue(); options.Continue == "" {
			return target, nil
		}
	}
}

// caughtUp returns kind's recovery if store has reached its target. Copy the
// cache into ClusterState after this check and before settle: the copy is
// then at least as new as what was checked.
func (r *Runtime) caughtUp(kind clusterstate.ResourceKind, store cache.Store) *recovery {
	r.healthMu.Lock()
	rec := r.recovering[kind]
	var target *proofTarget
	if rec != nil {
		target = rec.target
	}
	r.healthMu.Unlock()
	if target == nil || !target.reached(store) {
		return nil
	}
	return rec
}

// settle ends rec, unless a newer failure has replaced it.
func (r *Runtime) settle(kind clusterstate.ResourceKind, rec *recovery) {
	if rec == nil {
		return
	}
	r.healthMu.Lock()
	if r.recovering[kind] == rec {
		delete(r.recovering, kind)
	}
	changed := r.refreshKindsLocked()
	r.healthMu.Unlock()
	if changed {
		r.state.PublishQuietly()
	}
}

type listFunc func(context.Context, metav1.ListOptions) (runtime.Object, error)

func listOf[L runtime.Object](list func(context.Context, metav1.ListOptions) (L, error)) listFunc {
	return func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
		return list(ctx, options)
	}
}

// proofLists reads each kind exactly as its informer does: every namespace,
// with the same filter.
func proofLists(c kubernetes.Interface) map[clusterstate.ResourceKind]listFunc {
	const all = metav1.NamespaceAll
	return map[clusterstate.ResourceKind]listFunc{
		clusterstate.ResourceNodes:                    listOf(c.CoreV1().Nodes().List),
		clusterstate.ResourcePods:                     listOf(c.CoreV1().Pods(all).List),
		clusterstate.ResourceNamespaces:               listOf(c.CoreV1().Namespaces().List),
		clusterstate.ResourcePersistentVolumeClaims:   listOf(c.CoreV1().PersistentVolumeClaims(all).List),
		clusterstate.ResourcePersistentVolumes:        listOf(c.CoreV1().PersistentVolumes().List),
		clusterstate.ResourceDeployments:              listOf(c.AppsV1().Deployments(all).List),
		clusterstate.ResourceStatefulSets:             listOf(c.AppsV1().StatefulSets(all).List),
		clusterstate.ResourceReplicaSets:              listOf(c.AppsV1().ReplicaSets(all).List),
		clusterstate.ResourceServices:                 listOf(c.CoreV1().Services(all).List),
		clusterstate.ResourceIngresses:                listOf(c.NetworkingV1().Ingresses(all).List),
		clusterstate.ResourceNetworkPolicies:          listOf(c.NetworkingV1().NetworkPolicies(all).List),
		clusterstate.ResourceJobs:                     listOf(c.BatchV1().Jobs(all).List),
		clusterstate.ResourceCronJobs:                 listOf(c.BatchV1().CronJobs(all).List),
		clusterstate.ResourceHorizontalPodAutoscalers: listOf(c.AutoscalingV2().HorizontalPodAutoscalers(all).List),
		clusterstate.ResourceEndpointSlices:           listOf(c.DiscoveryV1().EndpointSlices(all).List),
		clusterstate.ResourceDaemonSets:               listOf(c.AppsV1().DaemonSets(all).List),
		clusterstate.ResourcePodWarningEvents: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			tweakToPodWarningEvents(&options)
			return c.CoreV1().Events(all).List(ctx, options)
		},
	}
}
