package acquisition

import (
	"context"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
)

// A watch can end so that client-go backs off before it reads the kind
// again, although no request failed: the server reports 410 Gone inside an
// accepted stream, or closes it at once. Changes made meanwhile are missing,
// and the kind may not be called current.

var goneStatus = &metav1.Status{Status: metav1.StatusFailure, Code: http.StatusGone, Reason: metav1.StatusReasonExpired}

// interruptedKind is one kind with a scripted watch, on which the API server
// changes objects without delivering them.
type interruptedKind struct {
	*flakyKind
	rt     *Runtime
	client *fake.Clientset
	kind   clusterstate.ResourceKind
	cancel context.CancelFunc
}

// startInterruptible starts a runtime whose Deployments and DaemonSets are
// named names, all at version 10, and waits until kind is current.
func startInterruptible(t *testing.T, kind clusterstate.ResourceKind, names ...string) *interruptedKind {
	t.Helper()
	return startInterruptibleEvery(t, proofInterval, kind, names...)
}

// startInterruptibleEvery is startInterruptible with another verification
// interval, the shortest time from a new watch to its proof.
func startInterruptibleEvery(t *testing.T, interval time.Duration, kind clusterstate.ResourceKind, names ...string) *interruptedKind {
	t.Helper()
	k := &interruptedKind{client: fake.NewSimpleClientset(), kind: kind}
	k.flakyKind = newFlakyKind(k.client, strings.ToLower(string(kind)))
	for _, name := range names {
		k.set(t, name, "10")
	}
	k.rt = NewRuntime("cluster-a", k.client)
	k.rt.SetLiveness(Liveness{Interval: interval, Timeout: time.Second, StaleAfter: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	k.cancel = cancel
	t.Cleanup(cancel)
	k.rt.Start(ctx)
	untilKind(t, k.rt, kind, clusterstate.AvailabilityCurrent, FailureNone)
	waitFor(t, 5*time.Second, func() bool { return k.live() != nil })
	settlePublications(t, k.rt)
	return k
}

func (k *interruptedKind) gvr() schema.GroupVersionResource {
	return appsv1.SchemeGroupVersion.WithResource(k.resource)
}

// set stores an object on the server, new or changed.
func (k *interruptedKind) set(t *testing.T, name, version string) {
	t.Helper()
	meta := metav1.ObjectMeta{Namespace: "apps", Name: name, ResourceVersion: version}
	var obj k8sruntime.Object = &appsv1.Deployment{ObjectMeta: meta}
	if k.kind == daemonSetKind {
		obj = &appsv1.DaemonSet{ObjectMeta: meta}
	}
	tracker := k.client.Tracker()
	err := tracker.Create(k.gvr(), obj, "apps")
	if apierrors.IsAlreadyExists(err) {
		err = tracker.Update(k.gvr(), obj, "apps")
	}
	if err != nil {
		t.Fatal(err)
	}
}

func (k *interruptedKind) remove(t *testing.T, name string) {
	t.Helper()
	if err := k.client.Tracker().Delete(k.gvr(), "apps", name); err != nil {
		t.Fatal(err)
	}
}

func (k *interruptedKind) live() *watch.FakeWatcher {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.watcher
}

func (k *interruptedKind) inventory(snap *clusterstate.ClusterSnapshot) []string {
	out := []string{}
	r := snap.Resources()
	for _, d := range r.Deployments {
		if k.kind == deploymentKind {
			out = append(out, d.Name+"@"+d.ResourceVersion)
		}
	}
	for _, d := range r.DaemonSets {
		if k.kind == daemonSetKind {
			out = append(out, d.Name+"@"+d.ResourceVersion)
		}
	}
	slices.Sort(out)
	return out
}

// expire ends the live watch with 410 Gone and returns once the runtime
// knows. A FakeWatcher's send is unbuffered, so the stream has it by then.
func (k *interruptedKind) expire(t *testing.T) {
	t.Helper()
	k.live().Error(goneStatus)
	untilKind(t, k.rt, k.kind, clusterstate.AvailabilityRecovering, FailureNone)
}

// recovers fails if any snapshot is current before a new watch runs or with
// another inventory than want.
func (k *interruptedKind) recovers(t *testing.T, watches int64, want ...string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		running := k.watchSeen.Load() > watches // read first: it only grows
		snap := k.rt.ClusterState().Latest()
		if !snap.KindHealth(k.kind).Current() {
			time.Sleep(time.Millisecond)
			continue
		}
		if !running && k.watchSeen.Load() == watches {
			t.Fatal("false CURRENT: no watch is running")
		}
		if got := k.inventory(snap); !slices.Equal(got, want) {
			t.Fatalf("false CURRENT: inventory %v, want %v", got, want)
		}
		return
	}
	t.Fatalf("%s never became current again", k.kind)
}

func TestInterruptedWatchIsNotCurrentUntilCaughtUp(t *testing.T) {
	changes := []struct {
		name string
		make func(*testing.T, *interruptedKind)
		want []string
	}{
		{"created", func(t *testing.T, k *interruptedKind) { k.set(t, "new", "20") }, []string{"api@10", "new@20", "web@10"}},
		{"updated", func(t *testing.T, k *interruptedKind) { k.set(t, "web", "20") }, []string{"api@10", "web@20"}},
		{"deleted", func(t *testing.T, k *interruptedKind) { k.remove(t, "web") }, []string{"api@10"}},
		{"deleted to zero", func(t *testing.T, k *interruptedKind) { k.remove(t, "web"); k.remove(t, "api") }, nil},
		{"unchanged", func(*testing.T, *interruptedKind) {}, []string{"api@10", "web@10"}},
	}
	// Deployments are a required kind and DaemonSets an auxiliary one.
	for _, kind := range []clusterstate.ResourceKind{deploymentKind, daemonSetKind} {
		for _, change := range changes {
			t.Run(string(kind)+" "+change.name, func(t *testing.T) {
				t.Parallel()
				k := startInterruptible(t, kind, "web", "api")
				time.Sleep(shortWatch + 100*time.Millisecond)
				watches := k.watchSeen.Load()
				change.make(t, k)
				k.expire(t)
				if got := k.rt.ClusterState().Latest().Acquisition(); got != clusterstate.AcquisitionHealthy {
					t.Errorf("aggregate state = %s, want HEALTHY as before", got)
				}
				if other := map[clusterstate.ResourceKind]clusterstate.ResourceKind{deploymentKind: daemonSetKind, daemonSetKind: deploymentKind}[kind]; !kindHealth(k.rt, other).Current() {
					t.Errorf("%s lost its availability to %s", other, kind)
				}
				k.recovers(t, watches, change.want...)
			})
		}
	}
	t.Run("changed after the interruption", func(t *testing.T) {
		t.Parallel()
		k := startInterruptible(t, deploymentKind, "web")
		time.Sleep(shortWatch + 100*time.Millisecond)
		watches := k.watchSeen.Load()
		k.expire(t)
		time.Sleep(3 * proofInterval) // a LIST made now would still equal the cache
		k.set(t, "new", "20")
		k.recovers(t, watches, "new@20", "web@10")
	})
	t.Run("renewed watch expires", func(t *testing.T) {
		t.Parallel()
		k := startInterruptible(t, deploymentKind, "web")
		time.Sleep(shortWatch + 100*time.Millisecond)
		renewals := k.watchSeen.Load()
		k.closeWatch()
		waitFor(t, 5*time.Second, func() bool { return k.watchSeen.Load() > renewals && k.live() != nil })
		k.set(t, "new", "20")
		watches := k.watchSeen.Load()
		k.expire(t)
		k.recovers(t, watches, "new@20", "web@10")
	})
	t.Run("short watch without an error", func(t *testing.T) {
		t.Parallel()
		k := startInterruptible(t, deploymentKind, "web")
		watches := k.watchSeen.Load()
		k.set(t, "new", "20")
		k.closeWatch()
		untilKind(t, k.rt, k.kind, clusterstate.AvailabilityRecovering, FailureNone)
		k.recovers(t, watches, "new@20", "web@10")
	})
}

// A second expiry replaces the first recovery instead of adding to it. The
// cost is one LIST by client-go for each expiry and one proof in total.
func TestRepeatedExpiryRecoversOnce(t *testing.T) {
	t.Parallel()
	k := startInterruptible(t, deploymentKind, "web")
	lists := k.lists.Load()
	watches := k.watchSeen.Load()
	for i := range int64(2) {
		waitFor(t, 20*time.Second, func() bool { return k.watchSeen.Load() == watches+i && k.live() != nil })
		k.expire(t)
	}
	k.set(t, "web", "20")
	k.recovers(t, watches+1, "web@20")
	time.Sleep(5 * proofInterval) // no proof may follow
	if got := k.lists.Load() - lists; got != 3 {
		t.Errorf("%d LISTs after two expiries, want 2 relists and 1 proof", got)
	}
	k.rt.healthMu.Lock()
	defer k.rt.healthMu.Unlock()
	if len(k.rt.recovering) != 0 {
		t.Errorf("recoveries left: %v", k.rt.recovering)
	}
}

// The API server ends every watch after some minutes. client-go renews it at
// once from where it stopped, so nothing is missed.
func TestRoutineWatchRenewalStaysCurrent(t *testing.T) {
	t.Parallel()
	k := startInterruptible(t, deploymentKind, "web")
	time.Sleep(shortWatch + 100*time.Millisecond)
	lists := k.lists.Load()
	for range 2 {
		watches := k.watchSeen.Load()
		k.closeWatch()
		deadline := time.Now().Add(shortWatch + 100*time.Millisecond)
		for time.Now().Before(deadline) {
			if h := kindHealth(k.rt, k.kind); !h.Current() {
				t.Fatalf("a routine renewal made the kind %s", h.Availability)
			}
			time.Sleep(time.Millisecond)
		}
		if k.watchSeen.Load() != watches+1 {
			t.Fatal("setup: the watch was not renewed once")
		}
	}
	if got := k.lists.Load(); got != lists {
		t.Errorf("%d LISTs for two routine renewals, want none", got-lists)
	}
}

// Stopping a runtime is not an interruption, and every stream ends with it.
func TestShutdownIsNotAnInterruption(t *testing.T) {
	forwarding := func() int {
		buf := make([]byte, 8<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*watchedStream).forward")
	}
	k := startInterruptible(t, deploymentKind, "web")
	waitFor(t, 5*time.Second, func() bool { return forwarding() >= len(k.rt.syncs) })
	k.cancel()
	k.rt.factory.Shutdown()
	k.rt.eventFactory.Shutdown()
	waitFor(t, 10*time.Second, func() bool { return forwarding() == 0 })
	for kind := range k.rt.syncs {
		if h := kindHealth(k.rt, kind); !h.Current() {
			t.Errorf("shutdown made %s %s", kind, h.Availability)
		}
	}
}

// The same expiry over real HTTP, with client-go's own stream decoder.
func TestExpiryOverHTTP(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	api.expired.Store("daemonsets")
	rt := NewRuntime("cluster-a", api.client(t))
	rt.SetLiveness(fastLiveness)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.Start(ctx)
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityRecovering, FailureNone)
	requireClusterUnaffected(t, rt)
	untilKind(t, rt, deploymentKind, clusterstate.AvailabilityCurrent, FailureNone)
	api.expired.Store("")
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityCurrent, FailureNone)
}

func TestWatchedStreamForwardsEverything(t *testing.T) {
	source := watch.NewFakeWithChanSize(100, false)
	interruptions := 0
	s := newWatchedStream(source, func() { interruptions++ })
	want := []watch.Event{{Type: watch.Added, Object: deployment("a")}, {Type: watch.Modified, Object: deployment("a")},
		{Type: watch.Bookmark, Object: deployment("")}, {Type: watch.Deleted, Object: deployment("a")}, {Type: watch.Error, Object: goneStatus}}
	for _, e := range want {
		source.Action(e.Type, e.Object)
	}
	source.Stop() // events sent before the end are still delivered
	var got []watch.Event
	for e := range s.ResultChan() {
		if e.Type == watch.Error && interruptions != 1 {
			t.Error("the reflector saw the error before the runtime")
		}
		got = append(got, e)
	}
	if !slices.Equal(got, want) || interruptions != 1 {
		t.Errorf("%d interruptions, events %v, want %v", interruptions, got, want)
	}
}

func TestWatchedStreamStops(t *testing.T) {
	for _, pending := range []watch.EventType{"", watch.Added, watch.Error} {
		source := watch.NewFakeWithChanSize(2, false)
		s := &watchedStream{Interface: source, events: make(chan watch.Event), done: make(chan struct{})}
		s.Stop()
		s.Stop() // client-go may stop a watch twice
		if pending != "" {
			source = watch.NewFakeWithChanSize(2, false)
			source.Action(pending, goneStatus)
			s.Interface = source
		}
		finished := make(chan struct{})
		go func() {
			s.forward(time.Now(), func() { t.Errorf("%q: a stopped stream was interrupted", pending) })
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatalf("%q: still forwarding after Stop", pending)
		}
	}
	// Nobody reads any more when the reflector stops with an event waiting.
	source := watch.NewFake()
	s := newWatchedStream(source, func() {})
	source.Add(deployment("a"))
	s.Stop()
	waitFor(t, 5*time.Second, func() bool {
		select {
		case _, open := <-s.events:
			return !open
		default:
			return false
		}
	})
}
