package acquisition

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func deployment(name string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: name, ResourceVersion: "1"}}
}

func startRuntime(t *testing.T, client *fake.Clientset) (*Runtime, context.Context) {
	t.Helper()
	rt := NewRuntime("cluster-a", client)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt.Start(ctx)
	return rt, ctx
}

// kindHealth reads the latest published snapshot, as a consumer does. It
// never publishes: a transition that does not reach Latest is a defect.
func kindHealth(rt *Runtime, kind clusterstate.ResourceKind) clusterstate.KindHealth {
	if snap := rt.ClusterState().Latest(); snap != nil {
		return snap.KindHealth(kind)
	}
	return clusterstate.KindHealth{}
}

func untilKind(t *testing.T, rt *Runtime, kind clusterstate.ResourceKind, want clusterstate.Availability, failure Failure) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if h := kindHealth(rt, kind); h.Availability == want && h.Failure == failure {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s = %+v, want %s %q", kind, kindHealth(rt, kind), want, failure)
}

func denyList(client *fake.Clientset, resource string) {
	client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errForbidden
	})
}

// Synchronized kinds are current whether or not they hold objects, and a
// kind nobody collects is neither empty nor unavailable.
func TestSynchronizedKindsAreCurrentEvenWhenEmpty(t *testing.T) {
	rt, _ := startRuntime(t, fake.NewSimpleClientset(deployment("web")))
	for _, tt := range []struct {
		kind clusterstate.ResourceKind
		want int
		n    func(clusterstate.ClusterResources) int
	}{
		{clusterstate.ResourceDeployments, 1, func(r clusterstate.ClusterResources) int { return len(r.Deployments) }},
		{clusterstate.ResourceStatefulSets, 0, func(r clusterstate.ClusterResources) int { return len(r.StatefulSets) }},
		{clusterstate.ResourceDaemonSets, 0, func(r clusterstate.ClusterResources) int { return len(r.DaemonSets) }},
	} {
		untilKind(t, rt, tt.kind, clusterstate.AvailabilityCurrent, FailureNone)
		if got := tt.n(rt.ClusterState().Latest().Resources()); got != tt.want {
			t.Errorf("%s: %d objects, want %d", tt.kind, got, tt.want)
		}
	}
	for _, kind := range []clusterstate.ResourceKind{"ConfigMaps", "Secrets", "Unsupported"} {
		if got := kindHealth(rt, kind).Availability; got != clusterstate.AvailabilityNotCollected {
			t.Errorf("%s = %s, want not collected", kind, got)
		}
	}
}

// Zero StatefulSets and Deployments nobody may list look identical in the
// snapshot's slices; only their health tells them apart.
func TestEmptyAndUnknownInventoriesStayDistinct(t *testing.T) {
	client := fake.NewSimpleClientset()
	denyList(client, "deployments")
	rt, _ := startRuntime(t, client)
	untilKind(t, rt, clusterstate.ResourceDeployments, clusterstate.AvailabilityUnavailable, FailurePermission)
	untilKind(t, rt, clusterstate.ResourceStatefulSets, clusterstate.AvailabilityCurrent, FailureNone)

	snap := rt.ClusterState().Latest()
	if r := snap.Resources(); r.Deployments != nil || r.StatefulSets != nil {
		t.Fatalf("setup: want both slices nil, got %v and %v", r.Deployments, r.StatefulSets)
	}
	if snap.KindHealth(clusterstate.ResourceDeployments).HasInventory() {
		t.Error("a denied kind that never loaded must not claim an inventory")
	}
	// Analyzers read a missing ResourceState as "nothing observed". Knowing
	// that a kind is empty must not change what they see.
	if _, ok := snap.ResourceState(clusterstate.ResourceStatefulSets); ok {
		t.Error("an empty required kind gained a ResourceState")
	}
}

// One required kind that never synchronizes keeps the whole cluster
// RESYNCING, as before. Deployments must still be known to be current.
func TestUnrelatedRequiredFailureLeavesOtherKindsCurrent(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		client := fake.NewSimpleClientset(deployment("web"))
		denyList(client, "horizontalpodautoscalers")
		rt, _ := startRuntime(t, client)
		untilKind(t, rt, clusterstate.ResourceHorizontalPodAutoscalers, clusterstate.AvailabilityUnavailable, FailurePermission)
		untilKind(t, rt, clusterstate.ResourceDeployments, clusterstate.AvailabilityCurrent, FailureNone)
		snap := rt.ClusterState().Latest()
		if snap.Acquisition() != clusterstate.AcquisitionResyncing || snap.Trustworthy() || rt.Failure() != FailurePermission {
			t.Fatalf("aggregate trust changed: %s, failure %q", snap.Acquisition(), rt.Failure())
		}
	})
	t.Run("not yet listed", func(t *testing.T) {
		api := newFakeAPI(t)
		api.held.Store("pods")
		rt := NewRuntime("cluster-a", api.client(t))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rt.Start(ctx)
		untilKind(t, rt, clusterstate.ResourceDeployments, clusterstate.AvailabilityCurrent, FailureNone)
		if got := kindHealth(rt, clusterstate.ResourcePods).Availability; got != clusterstate.AvailabilityPending {
			t.Fatalf("Pods = %s before the first list returned, want pending", got)
		}
		api.setMode(apiHealthy) // answers the held list
		untilKind(t, rt, clusterstate.ResourcePods, clusterstate.AvailabilityCurrent, FailureNone)
	})
}

// HasSynced turns true before the event handlers have copied the informer
// cache, so a snapshot could otherwise claim a current, partial inventory.
func TestCurrentNeverPrecedesTheCompleteInitialInventory(t *testing.T) {
	const n = 400
	var seed []runtime.Object
	for i := range n {
		seed = append(seed, deployment(fmt.Sprintf("web-%d", i)))
	}
	rt, _ := startRuntime(t, fake.NewSimpleClientset(seed...))
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		snap := rt.ClusterState().Latest()
		if snap == nil || !snap.KindHealth(clusterstate.ResourceDeployments).Current() {
			continue
		}
		if got := len(snap.Resources().Deployments); got != n {
			t.Fatalf("generation %d is current with %d of %d Deployments", snap.Generation(), got, n)
		}
		// The same informer, before its handlers have copied the list.
		rt.healthMu.Lock()
		defer rt.healthMu.Unlock()
		delete(rt.loaded, clusterstate.ResourceDeployments)
		if got, _ := rt.availabilityLocked(clusterstate.ResourceDeployments); got != clusterstate.AvailabilityPending {
			t.Fatalf("a synced informer whose list was not stored yet is %s, want pending", got)
		}
		return
	}
	t.Fatal("Deployments never became current")
}

// Aggregate recovery stays immediate. The kind itself waits for a proof,
// which starts only once its watch has worked for an interval and contact is
// confirmed.
func TestRecoveryProofWaitsForAWorkingWatch(t *testing.T) {
	rt, p, ctx := startScripted(t)
	kind := clusterstate.ResourceDeployments
	untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)

	rt.markFailure(kind, FailureUnreachable)
	untilKind(t, rt, kind, clusterstate.AvailabilityStale, FailureUnreachable)
	rt.watchResult(kind, nil)
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("Acquisition() = %s: aggregate recovery must be immediate, as before", got)
	}
	untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone)

	settle := func() { // a verifier tick once the interval has passed
		rt.healthMu.Lock()
		rt.recovering[kind].next = time.Now()
		rt.healthMu.Unlock()
		rt.verify(ctx)
	}
	rt.verify(ctx)
	untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone) // too early

	rt.watchResult(kind, errThrottled)
	settle()
	untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone) // watch failing again
	rt.watchResult(kind, nil)
	rt.verify(ctx)
	untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone) // a new backlog

	p.err.Store(errBox{errUnreachable})
	rt.setLastContact(time.Now().Add(-90 * time.Minute)) // tolerated, but not confirmed
	settle()
	untilKind(t, rt, kind, clusterstate.AvailabilityRecovering, FailureNone)

	p.err.Store(errBox{})
	settle()
	untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)
}

// While Deployments cannot be listed one is added and one is removed. No
// snapshot may call the inventory current until it shows both changes. A
// consumer checking health before and after reading data could not see this.
func TestNoSnapshotCallsAPreOutageInventoryCurrent(t *testing.T) {
	client := fake.NewSimpleClientset(deployment("kept"), deployment("removed"))
	flaky := newFlakyKind(client, "deployments")
	rt := NewRuntime("cluster-a", client)
	rt.SetLiveness(Liveness{Interval: 200 * time.Millisecond, Timeout: time.Second, StaleAfter: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.Start(ctx)
	kind := clusterstate.ResourceDeployments
	untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)

	flaky.failList(errForbidden)
	flaky.closeWatch()
	untilKind(t, rt, kind, clusterstate.AvailabilityStale, FailurePermission)
	if got := len(rt.ClusterState().Latest().Resources().Deployments); got != 2 {
		t.Fatalf("stale inventory has %d Deployments, want the last known 2", got)
	}
	apps := client.AppsV1().Deployments("apps")
	if _, err := apps.Create(ctx, deployment("added"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := apps.Delete(ctx, "removed", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	flaky.failList(nil)

	seen := map[clusterstate.Availability]bool{}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		snap := rt.ClusterState().Latest()
		h := snap.KindHealth(kind)
		seen[h.Availability] = true
		if !h.Current() {
			continue
		}
		names := map[string]bool{}
		for _, d := range snap.Resources().Deployments {
			names[d.Name] = true
		}
		if !names["kept"] || !names["added"] || names["removed"] {
			t.Fatalf("generation %d is current with pre-outage inventory %v", snap.Generation(), names)
		}
		if !seen[clusterstate.AvailabilityRecovering] {
			t.Fatal("went from stale to current without the recovering phase")
		}
		return
	}
	t.Fatalf("never became current again: %+v", kindHealth(rt, kind))
}

// Losing the API makes every kind stale with that cause and keeps the last
// inventory. Exercised over real HTTP.
func TestClusterOutageMakesEveryKindStale(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	rt, _ := startOnAPI(t, api.client(t))
	for kind := range rt.syncs {
		untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)
	}
	api.setMode(apiHang)
	for kind := range rt.syncs {
		untilKind(t, rt, kind, clusterstate.AvailabilityStale, FailureUnreachable)
	}
	api.setMode(apiHealthy)
	api.dropConnections()
	for kind := range rt.syncs {
		untilKind(t, rt, kind, clusterstate.AvailabilityCurrent, FailureNone)
	}
}

// A kind can change while the aggregate state does not. Consumers must see
// it, and analysis must not run for it.
func TestKindOnlyTransitionIsPublishedQuietly(t *testing.T) {
	rt, _, _ := startScripted(t)
	rt.markFailure(clusterstate.ResourcePods, FailurePermission) // aggregate: DEGRADED
	untilKind(t, rt, clusterstate.ResourceDeployments, clusterstate.AvailabilityCurrent, FailureNone)
	settlePublications(t, rt)

	rt.markFailure(clusterstate.ResourceDeployments, FailurePermission)
	if h := kindHealth(rt, clusterstate.ResourceDeployments); h.Availability != clusterstate.AvailabilityStale {
		t.Fatalf("Deployments = %+v in the latest snapshot", h)
	}
	select {
	case <-rt.ClusterState().Publications():
		t.Fatal("an unchanged aggregate state woke the coordinator")
	default:
	}
	generation := rt.ClusterState().Latest().Generation()
	rt.markFailure(clusterstate.ResourceDeployments, FailurePermission) // a retry failing the same way
	if got := rt.ClusterState().Latest().Generation(); got != generation {
		t.Fatalf("a repeated failure published generation %d after %d", got, generation)
	}
}

// settlePublications waits until every kind loaded, then drains the signal.
func settlePublications(t *testing.T, rt *Runtime) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool {
		rt.healthMu.Lock()
		defer rt.healthMu.Unlock()
		return len(rt.loaded) == len(rt.syncs)
	})
	select {
	case <-rt.ClusterState().Publications():
	default:
	}
}
