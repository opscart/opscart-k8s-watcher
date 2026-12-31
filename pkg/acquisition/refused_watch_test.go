package acquisition

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// client-go retries a refused or throttled WATCH request without reporting
// it. The kind stops being current with the first failure this package sees,
// long before the aggregate state gives up on it.

// refusals are the WATCH request errors client-go retries in place.
var refusals = []struct {
	name     string
	err      error
	category Failure
}{
	{"connection refused", errRefused, FailureUnreachable},
	{"HTTP 429", errThrottled, FailureUnknown},
}

// refuse ends the live watch and refuses the next ones. The aggregate
// tolerance of a minute cannot have passed when it returns.
func (k *interruptedKind) refuse(t *testing.T, err error) {
	t.Helper()
	k.failWatch(err)
	k.closeWatch()
	untilKind(t, k.rt, k.kind, clusterstate.AvailabilityRecovering, FailureNone)
	requireClusterUnaffected(t, k.rt)
}

// accept lets the next WATCH through and returns it. It resumes from the old
// version, so changes made meanwhile arrive only when the test sends them.
func (k *interruptedKind) accept(t *testing.T) {
	t.Helper()
	watches := k.watchSeen.Load()
	k.failWatch(nil)
	waitFor(t, 20*time.Second, func() bool { return k.watchSeen.Load() > watches && k.live() != nil })
}

// stays fails if the kind becomes current during several proof intervals.
func (k *interruptedKind) stays(t *testing.T, why string) {
	t.Helper()
	for deadline := time.Now().Add(6 * proofInterval); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if kindHealth(k.rt, k.kind).Current() {
			t.Fatalf("false CURRENT: %s", why)
		}
	}
}

// Over real HTTP: one kind's requests are refused while every other kind, the
// aggregate state and the number of LISTs stay as they are.
func TestRefusedWatchOverHTTP(t *testing.T) {
	t.Parallel()
	for _, kind := range []clusterstate.ResourceKind{deploymentKind, daemonSetKind} { // required and auxiliary
		for _, status := range []bool{false, true} {
			resource := map[clusterstate.ResourceKind]string{deploymentKind: "deployments", daemonSetKind: "daemonsets"}[kind]
			t.Run(map[bool]string{false: "connection refused ", true: "HTTP 429 "}[status]+resource, func(t *testing.T) {
				t.Parallel()
				api, transport := newFakeAPI(t), &refuseWatches{}
				transport.resource.Store("")
				rt := NewRuntime("cluster-a", api.client(t, func(base http.RoundTripper) http.RoundTripper {
					transport.base = base
					return transport
				}))
				rt.SetLiveness(Liveness{Interval: proofInterval, Timeout: time.Second, StaleAfter: time.Hour})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				rt.Start(ctx)
				for each := range rt.syncs {
					untilKind(t, rt, each, clusterstate.AvailabilityCurrent, FailureNone)
				}
				time.Sleep(shortWatch + 200*time.Millisecond)

				lists, target := api.lists.Load(), &transport.resource
				if status {
					target = &api.throttled
				}
				target.Store(resource)
				api.dropConnections()
				untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone)
				requireClusterUnaffected(t, rt)
				for each := range rt.syncs {
					if each != kind && !kindHealth(rt, each).Current() {
						t.Errorf("%s lost its availability to %s", each, kind)
					}
				}
				if got := api.lists.Load(); got != lists {
					t.Errorf("%d LISTs while the watch is refused, want none", got-lists)
				}

				target.Store("")
				untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)
				if got := api.lists.Load() - lists; got != 1 {
					t.Errorf("%d LISTs for the recovery, want the one proof", got)
				}
			})
		}
	}
}

// A brief failure ends only when the kind has caught up, although the watch
// works again and no LIST by client-go follows.
func TestBriefRefusalRecoversOnlyWhenCaughtUp(t *testing.T) {
	t.Parallel()
	for _, kind := range []clusterstate.ResourceKind{deploymentKind, daemonSetKind} {
		for _, refusal := range refusals {
			t.Run(string(kind)+" "+refusal.name, func(t *testing.T) {
				t.Parallel()
				k := startInterruptible(t, kind, "web")
				time.Sleep(shortWatch + 100*time.Millisecond)
				k.refuse(t, refusal.err)
				k.set(t, "web", "20")
				k.stays(t, "its watch is refused")
				watches := k.watchSeen.Load()
				k.accept(t)
				k.stays(t, "the change was not delivered yet")
				k.deliver(t, "web")
				k.recovers(t, watches, "web@20")
				requireClusterUnaffected(t, k.rt)
			})
		}
	}
}

// deliver sends the server's version of an object on the live watch.
func (k *interruptedKind) deliver(t *testing.T, name string) {
	t.Helper()
	obj, err := k.client.Tracker().Get(k.gvr(), "apps", name)
	if err != nil {
		t.Fatal(err)
	}
	k.live().Modify(obj)
}

// Failures that follow each other share one recovery and one LIST.
func TestRepeatedRefusalRecoversOnce(t *testing.T) {
	t.Parallel()
	k := startInterruptibleEvery(t, 3*shortWatch, deploymentKind, "web") // no proof before the second refusal
	time.Sleep(shortWatch + 100*time.Millisecond)
	lists := k.lists.Load()
	k.refuse(t, errRefused)
	k.accept(t)
	time.Sleep(shortWatch + 100*time.Millisecond)
	k.refuse(t, errThrottled)
	watches := k.watchSeen.Load()
	k.accept(t)
	k.recovers(t, watches, "web@10")
	if got := k.lists.Load() - lists; got != 1 {
		t.Errorf("%d LISTs for two refusals, want one proof", got)
	}
}

// client-go's retries of one refused watch are one transition.
func TestRetriedRefusalPublishesOnce(t *testing.T) {
	rt, _, _ := startScripted(t)
	settlePublications(t, rt)
	generation := rt.ClusterState().Latest().Generation()
	rt.watchResult(deploymentKind, errRefused)
	first := rt.ClusterState().Latest()
	if h := first.KindHealth(deploymentKind); h.Availability != clusterstate.AvailabilityRecovering || first.Generation() != generation {
		t.Fatalf("generation %d, %+v; want generation %d, RECOVERING", first.Generation(), h, generation)
	}
	rt.watchResult(deploymentKind, errRefused)
	rt.watchResult(deploymentKind, errThrottled)
	if rt.ClusterState().Latest() != first {
		t.Error("a retry published again")
	}
	select {
	case <-rt.ClusterState().Publications():
		t.Error("a kind-only transition woke the coordinator")
	default:
	}
}

// A proof answered after the watch failed again cannot end that failure.
func TestProofDoesNotOutlastANewRefusal(t *testing.T) {
	rt, _, ctx := startScripted(t)
	settlePublications(t, rt)
	rt.watchResult(deploymentKind, errRefused)
	rt.watchResult(deploymentKind, nil)
	rt.healthMu.Lock()
	rec := rt.recovering[deploymentKind]
	rt.healthMu.Unlock()
	rt.watchResult(deploymentKind, errRefused)
	rt.prove(ctx, deploymentKind, rec)
	rt.settle(deploymentKind, rec)
	untilKind(t, rt, deploymentKind, clusterstate.AvailabilityRecovering, FailureNone)
	rt.watchResult(deploymentKind, nil)
	untilKind(t, rt, deploymentKind, clusterstate.AvailabilityRecovering, FailureNone)
}

// The aggregate state still changes only once a run of failures is older than
// StaleAfter, and never for an auxiliary kind. The category appears then.
func TestRefusalKeepsAggregateTolerance(t *testing.T) {
	for _, kind := range []clusterstate.ResourceKind{deploymentKind, daemonSetKind} {
		for _, refusal := range refusals {
			t.Run(string(kind)+" "+refusal.name, func(t *testing.T) {
				rt, _, ctx := startScripted(t)
				settlePublications(t, rt)
				age := func(d time.Duration) {
					rt.watchResult(kind, refusal.err)
					rt.healthMu.Lock()
					wf := rt.watchFailing[kind]
					wf.since = time.Now().Add(-d)
					rt.watchFailing[kind] = wf
					rt.healthMu.Unlock()
					rt.verify(ctx)
				}
				for _, d := range []time.Duration{0, rt.liveness.StaleAfter - time.Minute} {
					age(d)
					requireClusterUnaffected(t, rt)
					untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone)
				}
				age(rt.liveness.StaleAfter)
				untilKind(t, rt, kind, clusterstate.AvailabilityStale, refusal.category)
				if kind == daemonSetKind {
					requireClusterUnaffected(t, rt)
				} else if got := acquisition(rt); got != clusterstate.AcquisitionDegraded || rt.Failure() != refusal.category {
					t.Errorf("aggregate = %s %q, want DEGRADED %q", got, rt.Failure(), refusal.category)
				}
			})
		}
	}
}

// What a comparison concludes from the snapshots of a refused watch.
func TestRefusedWatchProvesNoAbsenceOrMatch(t *testing.T) {
	t.Parallel()
	apps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps", ResourceVersion: "1"}}
	reference := NewRuntime("reference", fake.NewSimpleClientset(apps, deployment("web"), deployment("new")))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reference.Start(ctx)
	settlePublications(t, reference)
	target := startInterruptible(t, deploymentKind, "web")
	if _, err := target.client.CoreV1().Namespaces().Create(ctx, apps, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return len(target.rt.ClusterState().Latest().Resources().Namespaces) == 1 })
	rows := func() (web, added compare.Workload) {
		r, err := compare.Compare(compare.Request{Kinds: []compare.Kind{compare.Deployment},
			Reference: compare.Side{Cluster: "reference", Namespace: "apps", Snapshot: reference.ClusterState().Latest()},
			Target:    compare.Side{Cluster: "cluster-a", Namespace: "apps", Snapshot: target.rt.ClusterState().Latest()}})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Workloads) != 2 {
			t.Fatalf("%d rows, want new and web", len(r.Workloads))
		}
		return r.Workloads[1], r.Workloads[0]
	}
	want := func(when string, match compare.Configuration, pairing compare.Pairing) {
		t.Helper()
		if web, added := rows(); web.Configuration != match || added.Pairing != pairing {
			t.Fatalf("%s: web %s, new %s; want %s, %s", when, web.Configuration, added.Pairing, match, pairing)
		}
	}
	time.Sleep(shortWatch + 100*time.Millisecond)
	want("before", compare.ConfigurationMatch, compare.PairingReferenceOnly)
	target.refuse(t, errRefused)
	target.set(t, "new", "20") // exists now, but its event cannot arrive
	want("refused", compare.ConfigurationIncomplete, compare.PairingNotComparable)
	watches := target.watchSeen.Load()
	target.accept(t)
	want("accepted", compare.ConfigurationIncomplete, compare.PairingNotComparable)
	target.stays(t, "new was not delivered yet")
	target.deliver(t, "new")
	target.recovers(t, watches, "new@20", "web@10")
	want("caught up", compare.ConfigurationMatch, compare.PairingPaired)
}
