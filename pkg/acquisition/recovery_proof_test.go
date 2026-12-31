package acquisition

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

const deploymentKind = clusterstate.ResourceDeployments

func deploymentAt(name, version string) *appsv1.Deployment {
	d := deployment(name)
	d.ResourceVersion = version
	return d
}

// outage drives one Deployments outage that ends the hard way: the server
// refuses the re-WATCH until the kind is stale, then accepts it from the old
// resourceVersion. client-go does not relist, and changes made meanwhile
// arrive only when the test delivers them on the watch.
type outage struct {
	rt    *Runtime
	ctx   context.Context
	flaky *flakyKind
	apps  interface {
		Create(context.Context, *appsv1.Deployment, metav1.CreateOptions) (*appsv1.Deployment, error)
		Update(context.Context, *appsv1.Deployment, metav1.UpdateOptions) (*appsv1.Deployment, error)
		Delete(context.Context, string, metav1.DeleteOptions) error
	}
}

const proofInterval = 100 * time.Millisecond

func startOutage(t *testing.T, seed ...*appsv1.Deployment) *outage {
	t.Helper()
	client := fake.NewSimpleClientset()
	for _, d := range seed {
		if err := client.Tracker().Add(d); err != nil {
			t.Fatal(err)
		}
	}
	o := &outage{flaky: newFlakyKind(client, "deployments"), apps: client.AppsV1().Deployments("apps")}
	o.rt = NewRuntime("cluster-a", client)
	o.rt.SetLiveness(Liveness{Interval: proofInterval, Timeout: time.Second, StaleAfter: 2 * proofInterval})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	o.ctx = ctx
	o.rt.Start(ctx)
	untilKind(t, o.rt, deploymentKind, clusterstate.AvailabilityCurrent, FailureNone)
	time.Sleep(1100 * time.Millisecond) // client-go relists after a watch shorter than 1s

	o.flaky.failWatch(errRefused)
	o.flaky.closeWatch()
	untilKind(t, o.rt, deploymentKind, clusterstate.AvailabilityStale, FailureUnreachable)
	return o
}

// reconnect lets the server accept the watch again and waits for it.
func (o *outage) reconnect(t *testing.T) *watch.FakeWatcher {
	t.Helper()
	lists := o.flaky.lists.Load()
	o.flaky.failWatch(nil)
	untilKind(t, o.rt, deploymentKind, clusterstate.AvailabilityRecovering, FailureNone)
	if got := o.flaky.lists.Load(); got != lists {
		t.Fatalf("setup: the reflector relisted (%d -> %d)", lists, got)
	}
	o.flaky.mu.Lock()
	defer o.flaky.mu.Unlock()
	return o.flaky.watcher
}

func (o *outage) inventory() []string {
	var out []string
	for _, d := range o.rt.ClusterState().Latest().Resources().Deployments {
		out = append(out, d.Name+"@"+d.ResourceVersion)
	}
	slices.Sort(out)
	return out
}

// neverCurrent fails if the kind claims to be current at any time during
// many verification intervals.
func (o *outage) neverCurrent(t *testing.T, why string) {
	t.Helper()
	deadline := time.Now().Add(12 * proofInterval)
	for time.Now().Before(deadline) {
		if kindHealth(o.rt, deploymentKind).Current() {
			t.Fatalf("false CURRENT: %s; inventory %v", why, o.inventory())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (o *outage) wantCurrent(t *testing.T, want ...string) {
	t.Helper()
	untilKind(t, o.rt, deploymentKind, clusterstate.AvailabilityCurrent, FailureNone)
	if got := o.inventory(); !slices.Equal(got, want) {
		t.Fatalf("current inventory = %v, want %v", got, want)
	}
}

// A working watch and a reachable API do not prove that missed changes have
// arrived. However long they take, the kind may not be called current.
func TestDelayedWatchBacklogIsNeverCurrent(t *testing.T) {
	for _, tt := range []struct {
		name    string
		missed  func(*testing.T, *outage)
		deliver func(*watch.FakeWatcher)
		want    []string
	}{
		{"created", func(t *testing.T, o *outage) {
			if _, err := o.apps.Create(o.ctx, deploymentAt("new", "20"), metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}, func(w *watch.FakeWatcher) { w.Add(deploymentAt("new", "20")) }, []string{"new@20", "web@10"}},
		{"deleted", func(t *testing.T, o *outage) {
			if err := o.apps.Delete(o.ctx, "web", metav1.DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
		}, func(w *watch.FakeWatcher) { w.Delete(deploymentAt("web", "20")) }, nil},
		{"updated", func(t *testing.T, o *outage) {
			if _, err := o.apps.Update(o.ctx, deploymentAt("web", "20"), metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
		}, func(w *watch.FakeWatcher) { w.Modify(deploymentAt("web", "20")) }, []string{"web@20"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			o := startOutage(t, deploymentAt("web", "10"))
			tt.missed(t, o)
			w := o.reconnect(t)
			o.neverCurrent(t, "the change made during the outage was not delivered")
			// Another kind's health is no evidence for this one.
			if !kindHealth(o.rt, clusterstate.ResourceStatefulSets).Current() {
				t.Error("StatefulSets must stay current while Deployments catch up")
			}
			tt.deliver(w)
			o.wantCurrent(t, tt.want...)
		})
	}
}

// An unchanged kind delivers nothing after the watch resumes. It must still
// become current.
func TestUnchangedKindRecoversWithoutEvents(t *testing.T) {
	t.Parallel()
	o := startOutage(t, deploymentAt("web", "10"))
	o.reconnect(t)
	o.wantCurrent(t, "web@10")
}

// After a long outage the server accepts the WATCH and reports 410 Gone
// inside the stream. client-go relists only after its backoff.
func TestExpiredWatchIsNotCurrentBeforeTheRelist(t *testing.T) {
	t.Parallel()
	o := startOutage(t, deploymentAt("web", "10"))
	if err := o.apps.Delete(o.ctx, "web", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	w := o.reconnect(t)
	w.Error(&metav1.Status{Status: metav1.StatusFailure, Code: http.StatusGone, Reason: metav1.StatusReasonExpired})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		snap := o.rt.ClusterState().Latest()
		if snap.KindHealth(deploymentKind).Current() {
			if got := len(snap.Resources().Deployments); got != 0 {
				t.Fatalf("false CURRENT before the relist: %v", o.inventory())
			}
			return
		}
	}
	t.Fatal("never became current")
}

// A relist that returns nothing after the kind held objects is a real,
// current zero, but only once the removals are in the inventory.
func TestRelistToZeroIsCurrentAndEmpty(t *testing.T) {
	t.Parallel()
	o := startOutage(t, deploymentAt("web", "10"), deploymentAt("api", "11"))
	for _, name := range []string{"web", "api"} {
		if err := o.apps.Delete(o.ctx, name, metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	o.flaky.failWatch(errForbidden) // not retried in place: client-go relists
	lists := o.flaky.lists.Load()
	waitFor(t, 20*time.Second, func() bool { return o.flaky.lists.Load() > lists })
	o.flaky.failWatch(nil)
	o.wantCurrent(t)
}

// A watch that failed too briefly to degrade the kind still has a backlog.
func TestBriefWatchFailureNeedsProofToo(t *testing.T) {
	rt, _, _ := startScripted(t)
	settlePublications(t, rt)
	rt.watchResult(deploymentKind, errRefused)
	rt.watchResult(deploymentKind, nil)
	untilKind(t, rt, deploymentKind, clusterstate.AvailabilityRecovering, FailureNone)
	if got := rt.ClusterState().Latest().Acquisition(); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("aggregate state = %s, want HEALTHY as before", got)
	}
	select {
	case <-rt.ClusterState().Publications():
		t.Fatal("a kind-only transition woke the coordinator")
	default:
	}
}

// When the proof itself cannot be read the kind stays recovering, attempts
// back off, and nothing else notices.
func TestDeniedProofKeepsKindRecovering(t *testing.T) {
	t.Parallel()
	o := startOutage(t, deploymentAt("web", "10"))
	o.flaky.failList(errForbidden)
	o.reconnect(t)
	before := o.flaky.lists.Load()
	o.neverCurrent(t, "no LIST has succeeded")
	if got := o.flaky.lists.Load() - before; got < 1 || got > 5 { // 1.2s of doubling from 100ms
		t.Errorf("%d proof attempts in 12 intervals, want a few", got)
	}
	if got := o.rt.Failure(); got != FailureNone {
		t.Errorf("Failure() = %q from a failed proof", got)
	}
	o.flaky.failList(nil)
	o.wantCurrent(t, "web@10")
}

// A LIST answered after another failure began describes the time before it.
func TestProofFromBeforeANewFailureIsDiscarded(t *testing.T) {
	rt, _, ctx := startScripted(t)
	settlePublications(t, rt)
	fail := func() *recovery {
		rt.markFailure(deploymentKind, FailureUnreachable)
		rt.watchResult(deploymentKind, nil)
		rt.healthMu.Lock()
		defer rt.healthMu.Unlock()
		return rt.recovering[deploymentKind]
	}
	first, second := fail(), fail()
	rt.prove(ctx, deploymentKind, first)
	if h := kindHealth(rt, deploymentKind); h.Availability != clusterstate.AvailabilityRecovering {
		t.Fatalf("an old proof settled a new recovery: %+v", h)
	}
	rt.settle(deploymentKind, first) // checked before the second failure, settled after it
	if h := kindHealth(rt, deploymentKind); h.Availability != clusterstate.AvailabilityRecovering {
		t.Fatalf("settling an old recovery ended a new one: %+v", h)
	}
	rt.prove(ctx, deploymentKind, second)
	untilKind(t, rt, deploymentKind, clusterstate.AvailabilityCurrent, FailureNone)
}

// The proof adds no analysis pass, and does not give an empty required kind
// the ResourceState analyzers would read as an observation.
func TestProofIsInvisibleToAnalysis(t *testing.T) {
	rt, _, ctx := startScripted(t)
	settlePublications(t, rt)
	rt.watchResult(deploymentKind, errRefused)
	rt.watchResult(deploymentKind, nil)
	before := rt.ClusterState().Latest()
	rt.healthMu.Lock()
	rec := rt.recovering[deploymentKind]
	rt.healthMu.Unlock()
	rt.prove(ctx, deploymentKind, rec)
	after := rt.ClusterState().Latest()
	if !after.KindHealth(deploymentKind).Current() {
		t.Fatalf("not proven: %+v", after.KindHealth(deploymentKind))
	}
	if after.Generation() != before.Generation() {
		t.Errorf("generation moved from %d to %d", before.Generation(), after.Generation())
	}
	if _, ok := after.ResourceState(deploymentKind); ok || after.Resources().Deployments != nil {
		t.Error("the proof changed what analyzers see for an empty kind")
	}
	select {
	case <-rt.ClusterState().Publications():
		t.Error("the proof woke the coordinator")
	default:
	}
}

func TestEveryInformerHasAProofList(t *testing.T) {
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	if len(rt.lists) != len(rt.syncs) {
		t.Errorf("%d proof lists for %d informers", len(rt.lists), len(rt.syncs))
	}
	for kind := range rt.syncs {
		if rt.lists[kind] == nil {
			t.Errorf("%s has no proof list and could never recover", kind)
			continue
		}
		if _, err := rt.listTarget(context.Background(), kind); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestProofTargetReached(t *testing.T) {
	type versions map[string]string
	for _, tt := range []struct {
		name          string
		revision      string
		listed, store versions
		want          bool
	}{
		{"both empty", "50", nil, nil, true},
		{"same versions", "50", versions{"a": "10"}, versions{"a": "10"}, true},
		{"missing object", "50", versions{"a": "10"}, nil, false},
		{"older version", "50", versions{"a": "20"}, versions{"a": "10"}, false},
		{"shorter but newer version", "50", versions{"a": "9"}, versions{"a": "10"}, true},
		{"removal still due", "50", nil, versions{"a": "10"}, false},
		{"created after the LIST", "50", nil, versions{"a": "51"}, true},
		{"not numeric, equal", "x", versions{"a": "v1"}, versions{"a": "v1"}, true},
		{"not numeric, different", "x", versions{"a": "v1"}, versions{"a": "v2"}, false},
		{"not numeric, unlisted", "x", nil, versions{"a": "v2"}, false},
		{"no versions at all", "", versions{"a": ""}, versions{"a": ""}, false},
	} {
		target := &proofTarget{revision: revisionOf(tt.revision), listed: map[string]bool{}, awaited: map[string]string{}}
		for name, version := range tt.listed {
			if err := target.add(deploymentAt(name, version)); err != nil {
				t.Fatal(err)
			}
		}
		store := cache.NewStore(cache.MetaNamespaceKeyFunc)
		for name, version := range tt.store {
			_ = store.Add(deploymentAt(name, version))
		}
		if got := target.reached(store); got != tt.want {
			t.Errorf("%s: reached = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Large kinds are read in pages; every page belongs to the target.
func TestProofReadsEveryPage(t *testing.T) {
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	rt.lists[deploymentKind] = func(_ context.Context, o metav1.ListOptions) (runtime.Object, error) {
		if o.Limit != proofPageSize || o.ResourceVersion != "" {
			t.Errorf("options = %+v, want a paged consistent read", o)
		}
		if o.Continue == "" {
			return &appsv1.DeploymentList{ListMeta: metav1.ListMeta{ResourceVersion: "50", Continue: "next"},
				Items: []appsv1.Deployment{*deploymentAt("a", "10")}}, nil
		}
		return &appsv1.DeploymentList{ListMeta: metav1.ListMeta{ResourceVersion: "50"},
			Items: []appsv1.Deployment{*deploymentAt("b", "11")}}, nil
	}
	target, err := rt.listTarget(context.Background(), deploymentKind)
	if err != nil || len(target.listed) != 2 || target.revision != 50 {
		t.Fatalf("target = %+v, err %v", target, err)
	}
}
