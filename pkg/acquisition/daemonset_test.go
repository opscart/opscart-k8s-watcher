package acquisition

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const daemonSetKind = clusterstate.ResourceDaemonSets

func daemonSet(name string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: name, ResourceVersion: "1"}}
}

// requireClusterUnaffected asserts what every existing consumer reads.
func requireClusterUnaffected(t *testing.T, rt *Runtime) {
	t.Helper()
	untilState(t, rt, clusterstate.AcquisitionHealthy, 5*time.Second)
	if got := rt.Failure(); got != FailureNone {
		t.Errorf("Failure() = %q, want none", got)
	}
	if h := rt.Health(); h.Kinds != 16 || h.Synced != 16 || len(h.Degraded) != 0 || h.Failure != FailureNone {
		t.Errorf("Health() = %+v, want 16 of 16 required kinds synced", h)
	}
}

func TestDaemonSetFailureNeverReachesTheCluster(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*flakyKind)
		want  clusterstate.Availability
		cause Failure
	}{
		{"list denied", func(f *flakyKind) { f.failList(errForbidden) }, clusterstate.AvailabilityUnavailable, FailurePermission},
		{"list fails", func(f *flakyKind) { f.failList(fmt.Errorf("boom")) }, clusterstate.AvailabilityUnavailable, FailureUnknown},
		{"watch denied", func(f *flakyKind) { f.failWatch(errForbidden) }, clusterstate.AvailabilityStale, FailurePermission},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel() // recovery waits on client-go's backoff
			client := fake.NewSimpleClientset(append(seedAllKinds("seed"), daemonSet("agent"))...)
			flaky := newFlakyKind(client, "daemonsets")
			tt.setup(flaky)
			rt := NewRuntime("cluster-a", client)
			rt.SetLiveness(Liveness{Interval: 200 * time.Millisecond, Timeout: time.Second, StaleAfter: time.Minute})
			startAndSync(t, rt)
			untilKind(t, rt, daemonSetKind, tt.want, tt.cause)
			requireClusterUnaffected(t, rt)

			flaky.failList(nil)
			flaky.failWatch(nil)
			untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityCurrent, FailureNone)
			if got := len(rt.ClusterState().Latest().Resources().DaemonSets); got != 1 {
				t.Fatalf("%d DaemonSets after recovery, want 1", got)
			}
			requireClusterUnaffected(t, rt)
		})
	}
}

// Permission revoked later keeps the last inventory and says why it is old.
func TestRevokedDaemonSetAccessKeepsLastInventory(t *testing.T) {
	client := fake.NewSimpleClientset(daemonSet("agent"))
	flaky := newFlakyKind(client, "daemonsets")
	rt, _ := startSynced(t, client)
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityCurrent, FailureNone)
	flaky.failList(errForbidden)
	flaky.closeWatch()
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityStale, FailurePermission)
	if got := len(rt.ClusterState().Latest().Resources().DaemonSets); got != 1 {
		t.Fatalf("%d DaemonSets, want the last known 1", got)
	}
	requireClusterUnaffected(t, rt)
}

// A DaemonSet LIST that never returns must not hold back startup.
func TestUnansweredDaemonSetListDoesNotBlockStartup(t *testing.T) {
	api := newFakeAPI(t)
	api.held.Store("daemonsets")
	rt := NewRuntime("cluster-a", api.client(t))
	startAndSync(t, rt)
	requireClusterUnaffected(t, rt)
	if got := kindHealth(rt, daemonSetKind).Availability; got != clusterstate.AvailabilityPending {
		t.Fatalf("DaemonSets = %s, want pending", got)
	}
}

// DaemonSet changes reach snapshots but give analysis no reason to run, and
// they are not evidence of API contact: the kind may not influence the
// cluster's trust in either direction.
func TestDaemonSetChangesDoNotWakeAnalysis(t *testing.T) {
	client := fake.NewSimpleClientset()
	rt, ctx := startSynced(t, client)
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityCurrent, FailureNone)
	settlePublications(t, rt)
	contact := rt.LastContact()

	api := client.AppsV1().DaemonSets("ops")
	count := func(n int) func() bool {
		return func() bool { return len(rt.ClusterState().Latest().Resources().DaemonSets) == n }
	}
	if _, err := api.Create(ctx, daemonSet("agent"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, count(1))
	if err := api.Delete(ctx, "agent", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, count(0))
	if !kindHealth(rt, daemonSetKind).Current() {
		t.Error("deleting the last DaemonSet must leave a current, empty inventory")
	}
	select {
	case <-rt.ClusterState().Publications():
		t.Error("a DaemonSet change woke the coordinator")
	default:
	}
	if !rt.LastContact().Equal(contact) {
		t.Error("a DaemonSet change counted as API contact")
	}
}

// Lost contact makes DaemonSets stale with everything else, but they cannot
// delay the cluster's recovery.
func TestDaemonSetsDoNotDelayClusterRecovery(t *testing.T) {
	rt, p, ctx := startScripted(t)
	settlePublications(t, rt)
	p.err.Store(errBox{errUnreachable})
	rt.setLastContact(time.Now().Add(-3 * time.Hour))
	rt.verify(ctx)
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityStale, FailureUnreachable)

	p.err.Store(errBox{})
	rt.verify(ctx)
	for kind := range rt.syncs {
		if kind != daemonSetKind {
			rt.watchResult(kind, nil)
		}
	}
	requireClusterUnaffected(t, rt)
	if h := kindHealth(rt, daemonSetKind); h.Availability != clusterstate.AvailabilityStale {
		t.Fatalf("DaemonSets = %+v without their own watch, want stale", h)
	}
}

// A permanently denied kind retries on client-go's growing backoff, and
// shutdown ends every informer at once, including one that is backing off.
func TestDeniedDaemonSetsBackOffAndShutDown(t *testing.T) {
	client := fake.NewSimpleClientset()
	flaky := newFlakyKind(client, "daemonsets")
	flaky.failList(errForbidden)
	rt := NewRuntime("cluster-a", client)
	ctx, cancel := context.WithCancel(context.Background())
	rt.Start(ctx)
	untilKind(t, rt, daemonSetKind, clusterstate.AvailabilityUnavailable, FailurePermission)
	time.Sleep(3 * time.Second)
	if got := flaky.lists.Load(); got > 4 { // delays start at 0.8–1.6s and double
		t.Errorf("%d LIST attempts in 3s", got)
	}
	cancel()
	done := make(chan struct{})
	go func() {
		rt.factory.Shutdown() // waits for every informer goroutine
		rt.eventFactory.Shutdown()
		<-rt.verifierDone
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("informer goroutines outlived cancellation")
	}
}
