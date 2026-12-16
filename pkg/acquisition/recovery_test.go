package acquisition

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// flakyKind scripts one resource kind's API behavior on a fake clientset:
// its LIST and WATCH can each be made to fail with a chosen error, and the
// live watch can be closed to force the reflector to relist — exactly what a
// real API server does when it times a watch out.
type flakyKind struct {
	resource  string
	listErr   atomic.Value // error; nil when healthy
	watchErr  atomic.Value
	lists     atomic.Int64
	mu        sync.Mutex
	watcher   *watch.FakeWatcher
	watchSeen atomic.Int64
}

type errBox struct{ err error }

func newFlakyKind(client *fake.Clientset, resource string) *flakyKind {
	f := &flakyKind{resource: resource}
	f.listErr.Store(errBox{})
	f.watchErr.Store(errBox{})
	client.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) {
		f.lists.Add(1)
		if err := f.listErr.Load().(errBox).err; err != nil {
			return true, nil, err
		}
		return false, nil, nil
	})
	client.PrependWatchReactor(resource, func(k8stesting.Action) (bool, watch.Interface, error) {
		if err := f.watchErr.Load().(errBox).err; err != nil {
			return true, nil, err
		}
		w := watch.NewFake()
		f.mu.Lock()
		f.watcher = w
		f.mu.Unlock()
		f.watchSeen.Add(1)
		return true, w, nil
	})
	return f
}

func (f *flakyKind) failList(err error)  { f.listErr.Store(errBox{err}) }
func (f *flakyKind) failWatch(err error) { f.watchErr.Store(errBox{err}) }

// closeWatch ends the live watch, as a server-side watch timeout would.
func (f *flakyKind) closeWatch() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.watcher != nil {
		f.watcher.Stop()
		f.watcher = nil
	}
}

func startSynced(t *testing.T, client *fake.Clientset) (*Runtime, context.Context) {
	t.Helper()
	rt := NewRuntime("cluster-a", client)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt.Start(ctx)
	syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
	defer syncCancel()
	if !rt.WaitForSync(syncCtx) {
		t.Fatal("initial sync did not complete")
	}
	waitFor(t, 5*time.Second, func() bool {
		return rt.ClusterState().Publish().Acquisition() == clusterstate.AcquisitionHealthy
	})
	return rt, ctx
}

func acquisition(rt *Runtime) clusterstate.AcquisitionState {
	return rt.ClusterState().Publish().Acquisition()
}

var (
	errUnauthorized = apierrors.NewUnauthorized("synthetic credential rejected")
	errForbidden    = apierrors.NewForbidden(schema.GroupResource{Resource: "networkpolicies"}, "", fmt.Errorf("synthetic denial"))
)

// A failed relist degrades the cluster; once the relist succeeds again the
// cluster must recover on its own — for an empty kind (no objects, so no
// event ever fires) and for a kind whose objects are unchanged (the informer
// treats that relist as a resync notification, which is not requested here).
func TestRelistRecoversWithoutResourceEvents(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		seeded bool
		err    error
		want   Failure
	}{
		{"empty kind after 401", false, errUnauthorized, FailureAuthentication},
		{"empty kind after 403", false, errForbidden, FailurePermission},
		{"unchanged kind after 401", true, errUnauthorized, FailureAuthentication},
		{"unchanged kind after 403", true, errForbidden, FailurePermission},
		{"empty kind after transport failure", false, &url.Error{Op: "Get", URL: "https://api.invalid/x", Err: fmt.Errorf("connection reset")}, FailureUnreachable},
		{"empty kind after credential failure", false, &url.Error{Op: "Get", URL: "https://api.invalid/x", Err: fmt.Errorf("%w", clientconfig.ErrCredentialUnavailable)}, FailureCredential},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel() // each case waits on client-go's reflector backoff
			client := fake.NewSimpleClientset()
			if tt.seeded {
				_, _ = client.NetworkingV1().NetworkPolicies("apps").Create(context.Background(),
					&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny-all", Namespace: "apps"}}, metav1.CreateOptions{})
			}
			kind := newFlakyKind(client, "networkpolicies")
			rt, _ := startSynced(t, client)

			kind.failList(tt.err)
			kind.closeWatch()
			waitFor(t, 10*time.Second, func() bool { return isDegraded(rt, clusterstate.ResourceNetworkPolicies) })
			if got := acquisition(rt); got != clusterstate.AcquisitionDegraded || rt.ClusterState().Publish().Trustworthy() {
				t.Fatalf("Acquisition() = %s while LIST fails, want untrustworthy DEGRADED", got)
			}

			if got := rt.Failure(); got != tt.want {
				t.Fatalf("Failure() = %q, want sanitized category %q", got, tt.want)
			}

			kind.failList(nil)
			waitFor(t, 15*time.Second, func() bool { return acquisition(rt) == clusterstate.AcquisitionHealthy })
			if got := rt.Failure(); got != FailureNone {
				t.Fatalf("Failure() = %q after recovery, want none", got)
			}
			policies := rt.ClusterState().Publish().Resources().NetworkPolicies
			if want := map[bool]int{false: 0, true: 1}[tt.seeded]; len(policies) != want {
				t.Fatalf("recovered snapshot has %d policies, want %d", len(policies), want)
			}
		})
	}
}

// HasSynced stays true for the life of an informer, so it cannot show that a
// relist succeeded. When LIST works but WATCH is refused the cluster must
// stay degraded; it recovers only once the server accepts the watch.
func TestListSuccessWithoutWatchIsNotRecovery(t *testing.T) {
	t.Parallel()
	client := fake.NewSimpleClientset()
	kind := newFlakyKind(client, "networkpolicies")
	rt, _ := startSynced(t, client)

	kind.failList(errUnauthorized)
	kind.failWatch(errForbidden)
	kind.closeWatch()
	waitFor(t, 10*time.Second, func() bool { return isDegraded(rt, clusterstate.ResourceNetworkPolicies) })

	kind.failList(nil) // LIST succeeds again, WATCH is still forbidden
	lists := kind.lists.Load()
	waitFor(t, 10*time.Second, func() bool { return kind.lists.Load() > lists })
	if got := acquisition(rt); got != clusterstate.AcquisitionDegraded {
		t.Fatalf("Acquisition() = %s with WATCH still refused, want DEGRADED", got)
	}

	kind.failWatch(nil)
	waitFor(t, 15*time.Second, func() bool { return acquisition(rt) == clusterstate.AcquisitionHealthy })
}

// An event can be backlog from before the failure, so it must not clear a
// degraded mark by itself.
func TestResourceEventIsNotRecoveryEvidence(t *testing.T) {
	rt, _ := startSynced(t, fake.NewSimpleClientset())
	rt.markDegraded(clusterstate.ResourcePods)

	rt.syncs[clusterstate.ResourcePods]() // what an informer event handler runs

	if !isDegraded(rt, clusterstate.ResourcePods) || acquisition(rt) != clusterstate.AcquisitionDegraded {
		t.Fatal("an event cleared a degraded kind without a successful LIST/WATCH")
	}
}

// Recovered data must already be in ClusterState when trustworthy state is
// first published, never a stale copy stamped HEALTHY.
func TestRecoveredDataIsPublishedBeforeTrustworthyState(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "apps"}})
	rt, _ := startSynced(t, client)
	if got := len(rt.ClusterState().Publish().Resources().Pods); got != 1 {
		t.Fatalf("setup: %d pods in state, want 1", got)
	}

	rt.markDegraded(clusterstate.ResourcePods)
	rt.state.Update(clusterstate.ClusterResources{Pods: []*corev1.Pod{}}) // state lags the informer cache

	rt.watchEstablished(clusterstate.ResourcePods)

	snap := rt.ClusterState().Publish()
	if !snap.Trustworthy() || len(snap.Resources().Pods) != 1 {
		t.Fatalf("trustworthy=%v pods=%d, want recovered snapshot carrying the informer cache", snap.Trustworthy(), len(snap.Resources().Pods))
	}
}

// Concurrent health transitions must leave the aggregate consistent with the
// degraded set, whatever the interleaving.
func TestConcurrentHealthTransitionsLeaveConsistentState(t *testing.T) {
	rt, _ := startSynced(t, fake.NewSimpleClientset())
	kinds := []clusterstate.ResourceKind{clusterstate.ResourcePods, clusterstate.ResourceNodes, clusterstate.ResourceJobs}
	for round := 0; round < 300; round++ {
		var wg sync.WaitGroup
		for i, kind := range kinds {
			wg.Add(2)
			go func() { defer wg.Done(); rt.markDegraded(kind) }()
			go func() { defer wg.Done(); rt.markRecovered(kinds[(i+1)%len(kinds)]) }()
		}
		wg.Wait()
		rt.healthMu.Lock()
		degraded := len(rt.degradedKinds) > 0
		rt.healthMu.Unlock()
		want := clusterstate.AcquisitionHealthy
		if degraded {
			want = clusterstate.AcquisitionDegraded
		}
		if got := acquisition(rt); got != want {
			t.Fatalf("round %d: Acquisition() = %s with degraded=%v, want %s", round, got, degraded, want)
		}
		for _, kind := range kinds {
			rt.markRecovered(kind)
		}
	}
}

func TestClassifyFailure(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want Failure
	}{
		{"none", nil, FailureNone},
		{"credential provider", fmt.Errorf("Get x: %w", clientconfig.ErrCredentialUnavailable), FailureCredential},
		{"401", errUnauthorized, FailureAuthentication},
		{"403", errForbidden, FailurePermission},
		{"deadline", context.DeadlineExceeded, FailureUnreachable},
		{"url error", &url.Error{Op: "Get", URL: "https://api.invalid", Err: fmt.Errorf("refused")}, FailureUnreachable},
		{"unrecognized", fmt.Errorf("something else"), FailureUnknown},
	} {
		if got := ClassifyFailure(tt.err); got != tt.want {
			t.Errorf("%s: ClassifyFailure = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestFailureReportsHighestPriorityCategoryOnly(t *testing.T) {
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	rt.markFailure(clusterstate.ResourcePods, FailureUnreachable)
	rt.markFailure(clusterstate.ResourceNodes, FailureAuthentication)
	if got := rt.Failure(); got != FailureAuthentication {
		t.Fatalf("Failure() = %q, want the root-most category", got)
	}
}

// While a kind is failing, the cluster can change. When the LIST recovers, the
// relist delivers those changes as ordinary events, possibly after recovery is
// first noticed. At no point may a trustworthy snapshot be missing an object
// that never stopped existing — that gap is what would resolve an incident
// that is still open — and the changes made during the outage must arrive.
func TestRecoveryWithPendingRelistUpdatesNeverPublishesIncompleteTrust(t *testing.T) {
	existing := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "apps"}}
	client := fake.NewSimpleClientset(existing)
	kind := newFlakyKind(client, "pods")
	rt, ctx := startSynced(t, client)

	var trustedWithoutExisting atomic.Bool
	stop := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if snap := rt.ClusterState().Latest(); snap != nil && snap.Trustworthy() {
				found := false
				for _, pod := range snap.Resources().Pods {
					found = found || pod.Name == "web-0"
				}
				if !found {
					trustedWithoutExisting.Store(true)
				}
			}
			time.Sleep(time.Millisecond)
		}
	}()

	kind.failList(errUnauthorized)
	kind.closeWatch()
	waitFor(t, 10*time.Second, func() bool { return isDegraded(rt, clusterstate.ResourcePods) })
	// The cluster changes during the outage: a new pod appears.
	if _, err := client.CoreV1().Pods("apps").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "apps"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	kind.failList(nil)

	waitFor(t, 20*time.Second, func() bool {
		snap := rt.ClusterState().Latest()
		return snap != nil && snap.Trustworthy() && len(snap.Resources().Pods) == 2
	})
	close(stop)
	sampler.Wait()
	if trustedWithoutExisting.Load() {
		t.Fatal("a trustworthy snapshot was published without a pod that never stopped existing")
	}
}
