package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// clusterFixture scripts per-cluster client behavior for startup tests. A
// cluster's client can be made unavailable (construction fails) or "down"
// (construction succeeds but every LIST is rejected, as for a rejected
// credential), and later restored.
type clusterFixture struct {
	mu       sync.Mutex
	clients  map[string]*fake.Clientset
	buildErr map[string]error
	listErr  map[string]error
	built    map[string]int
}

func newClusterFixture() *clusterFixture {
	return &clusterFixture{clients: map[string]*fake.Clientset{}, buildErr: map[string]error{}, listErr: map[string]error{}, built: map[string]int{}}
}

func (f *clusterFixture) failBuild(name string, err error) {
	f.mu.Lock()
	f.buildErr[name] = err
	f.mu.Unlock()
}
func (f *clusterFixture) failList(name string, err error) {
	f.mu.Lock()
	f.listErr[name] = err
	f.mu.Unlock()
}
func (f *clusterFixture) builds(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.built[name]
}

// namespace gives each cluster a distinguishable object so isolation can be
// asserted from the data each cluster ends up holding.
func (f *clusterFixture) factory(namespaces map[string]string) kubeClientFactory {
	return func(name string, _ *apiCounters) (kubernetes.Interface, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.built[name]++
		if err := f.buildErr[name]; err != nil {
			return nil, err
		}
		client := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespaces[name]}})
		client.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if err := f.listErr[name]; err != nil {
				return true, nil, err
			}
			return false, nil, nil
		})
		f.clients[name] = client
		return client, nil
	}
}

// retryClock makes retries immediate while recording the delays requested.
type retryClock struct {
	mu     sync.Mutex
	delays []time.Duration
}

func (c *retryClock) wait(ctx context.Context, d time.Duration) bool {
	c.mu.Lock()
	c.delays = append(c.delays, d)
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-time.After(2 * time.Millisecond):
		return true
	}
}

func (c *retryClock) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.delays) }

func testServer(clusters []string, factory kubeClientFactory, clock *retryClock) *server {
	srv := newServer(clusters, store.NullStore{}, 0, false)
	srv.kubeClientFor = factory
	srv.clientRetry = clientRetry{initial: time.Millisecond, max: 8 * time.Millisecond, jitter: 0.2, wait: clock.wait}
	return srv
}

func untilTrue(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func hasScan(srv *server, cluster string) func() bool {
	return func() bool {
		state := srv.getState(cluster)
		state.mu.RLock()
		defer state.mu.RUnlock()
		return state.scan != nil
	}
}

func availabilityOf(srv *server, cluster string) clusterAvailability {
	return srv.getState(cluster).availability(time.Now())
}

func stopStartup(t *testing.T, cancel context.CancelFunc, srv *server) {
	t.Helper()
	cancel()
	done := make(chan struct{})
	go func() { srv.backgroundWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("background goroutines did not stop after cancellation")
	}
}

func TestBackoffIsBoundedExponentialWithJitter(t *testing.T) {
	cfg := clientRetry{initial: time.Second, max: 16 * time.Second, jitter: 0.2}.withDefaults()
	b := &backoff{cfg: cfg}
	base := time.Second
	for attempt := 0; attempt < 12; attempt++ {
		d := b.next()
		want := min(base<<min(attempt, 10), cfg.max)
		low, high := time.Duration(float64(want)*0.8), min(time.Duration(float64(want)*1.2), cfg.max)
		if d < low || d > high {
			t.Fatalf("attempt %d delay %s outside [%s, %s]", attempt, d, low, high)
		}
	}
	b.reset()
	if d := b.next(); d > 1200*time.Millisecond {
		t.Fatalf("delay after reset = %s, want the initial delay", d)
	}
}

func TestFirstClusterUnavailableDoesNotBlockHealthySecond(t *testing.T) {
	fx := newClusterFixture()
	fx.failBuild("first", fmt.Errorf("%w: synthetic provider outage", clientconfig.ErrCredentialUnavailable))
	clock := &retryClock{}
	srv := testServer([]string{"first", "second"}, fx.factory(map[string]string{"first": "ns-first", "second": "ns-second"}), clock)
	ctx, cancel := context.WithCancel(context.Background())
	defer stopStartup(t, cancel, srv)

	started := time.Now()
	if err := srv.startClusters(ctx); err != nil {
		t.Fatalf("startClusters with an unavailable first cluster = %v, want nil", err)
	}
	if time.Since(started) > 5*time.Second {
		t.Fatal("startup waited on the unavailable cluster")
	}

	untilTrue(t, 15*time.Second, "healthy second cluster to report", hasScan(srv, "second"))
	if av := availabilityOf(srv, "second"); av.State != availReporting {
		t.Fatalf("second availability = %+v, want Reporting", av)
	}
	if av := availabilityOf(srv, "first"); av.State != availUnavailable || av.Reason != "Credential unavailable" {
		t.Fatalf("first availability = %+v, want Unavailable/Credential unavailable", av)
	}

	// The provider recovers: the first cluster joins without a restart, and
	// the healthy cluster's client is never rebuilt.
	fx.failBuild("first", nil)
	untilTrue(t, 15*time.Second, "first cluster to recover and report", hasScan(srv, "first"))
	if av := availabilityOf(srv, "first"); av.State != availReporting || av.Reason != "" {
		t.Fatalf("recovered first availability = %+v, want Reporting", av)
	}
	if got := fx.builds("second"); got != 1 {
		t.Fatalf("healthy cluster's client built %d times, want exactly 1", got)
	}
	if clock.count() == 0 {
		t.Fatal("recovery did not go through the backoff schedule")
	}
}

func TestEachClusterKeepsItsOwnClientAndData(t *testing.T) {
	fx := newClusterFixture()
	fx.failBuild("a", errors.New("synthetic outage"))
	srv := testServer([]string{"a", "b"}, fx.factory(map[string]string{"a": "ns-a", "b": "ns-b"}), &retryClock{})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopStartup(t, cancel, srv)
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	fx.failBuild("a", nil)
	untilTrue(t, 15*time.Second, "both clusters to report", func() bool { return hasScan(srv, "a")() && hasScan(srv, "b")() })

	for cluster, want := range map[string]string{"a": "ns-a", "b": "ns-b"} {
		state := srv.getState(cluster)
		state.mu.RLock()
		namespaces := state.scan.namespaces
		state.mu.RUnlock()
		if len(namespaces) != 1 || namespaces[0].Name != want {
			t.Fatalf("cluster %s holds namespaces %v, want only %s", cluster, namespaces, want)
		}
	}
}

// Clusters whose clients build but whose API never answers would, with
// sequential waits, cost one acquisitionSyncTimeout each. Startup must not
// wait on any of them, whether it is the first cluster or all of them.
func TestUnreachableClustersDoNotAccumulateStartupTimeouts(t *testing.T) {
	for _, tt := range []struct {
		name string
		down []string
	}{
		{"first and a secondary", []string{"c1", "c3"}},
		{"all clusters", []string{"c1", "c2", "c3"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fx := newClusterFixture()
			for _, name := range tt.down {
				fx.failList(name, errors.New("synthetic rejection"))
			}
			srv := testServer([]string{"c1", "c2", "c3"}, fx.factory(map[string]string{"c1": "n1", "c2": "n2", "c3": "n3"}), &retryClock{})
			ctx, cancel := context.WithCancel(context.Background())
			defer stopStartup(t, cancel, srv)

			started := time.Now()
			if err := srv.startClusters(ctx); err != nil {
				t.Fatalf("startClusters = %v, want nil even with unreachable clusters", err)
			}
			if elapsed := time.Since(started); elapsed > 3*time.Second {
				t.Fatalf("startup took %s; it must not wait on unreachable clusters", elapsed)
			}
			for _, name := range []string{"c1", "c2", "c3"} {
				down := false
				for _, d := range tt.down {
					down = down || d == name
				}
				if !down {
					untilTrue(t, 15*time.Second, name+" to report", hasScan(srv, name))
				}
			}
		})
	}
}

func TestAllClustersUnavailableStillStarts(t *testing.T) {
	fx := newClusterFixture()
	for _, name := range []string{"a", "b"} {
		fx.failBuild(name, errors.New("synthetic outage"))
	}
	clock := &retryClock{}
	srv := testServer([]string{"a", "b"}, fx.factory(nil), clock)
	ctx, cancel := context.WithCancel(context.Background())
	defer stopStartup(t, cancel, srv)

	if err := srv.startClusters(ctx); err != nil {
		t.Fatalf("startClusters = %v, want the dashboard to start with every cluster down", err)
	}
	untilTrue(t, 5*time.Second, "retries to be scheduled", func() bool { return clock.count() >= 2 })
	for _, name := range []string{"a", "b"} {
		if av := availabilityOf(srv, name); av.State != availUnavailable || av.Reason != "Client configuration error" {
			t.Fatalf("%s availability = %+v", name, av)
		}
	}
}

func TestSingleClusterStartupKeepsFailFast(t *testing.T) {
	t.Run("client cannot be built", func(t *testing.T) {
		fx := newClusterFixture()
		fx.failBuild("only", errors.New("synthetic outage"))
		clock := &retryClock{}
		srv := testServer([]string{"only"}, fx.factory(nil), clock)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		err := srv.startClusters(ctx)
		if err == nil || !strings.Contains(err.Error(), "initial scan") {
			t.Fatalf("startClusters = %v, want a fatal initial scan error", err)
		}
		srv.backgroundWG.Wait() // no retry goroutine may exist in single-cluster mode
		if clock.count() != 0 || fx.builds("only") != 1 {
			t.Fatalf("single cluster retried: waits=%d builds=%d", clock.count(), fx.builds("only"))
		}
	})
	t.Run("healthy cluster bootstraps synchronously", func(t *testing.T) {
		fx := newClusterFixture()
		srv := testServer([]string{"only"}, fx.factory(map[string]string{"only": "ns"}), &retryClock{})
		ctx, cancel := context.WithCancel(context.Background())
		defer stopStartup(t, cancel, srv)

		if err := srv.startClusters(ctx); err != nil {
			t.Fatal(err)
		}
		if !hasScan(srv, "only")() {
			t.Fatal("single-cluster startup must return with the first scan already produced")
		}
	})
}

func TestShutdownWhileRetriesArePending(t *testing.T) {
	fx := newClusterFixture()
	fx.failBuild("a", errors.New("synthetic outage"))
	fx.failBuild("b", errors.New("synthetic outage"))
	srv := newServer([]string{"a", "b"}, store.NullStore{}, 0, false)
	srv.kubeClientFor = fx.factory(nil)
	srv.clientRetry = clientRetry{initial: time.Hour, max: time.Hour} // real timers: retries stay pending
	ctx, cancel := context.WithCancel(context.Background())

	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	stopStartup(t, cancel, srv)
	if fx.builds("a") != 1 || fx.builds("b") != 1 {
		t.Fatalf("a retry ran despite the hour-long delay: a=%d b=%d", fx.builds("a"), fx.builds("b"))
	}
}

func TestStartingTwiceNeverDuplicatesRuntimesOrCoordinators(t *testing.T) {
	fx := newClusterFixture()
	srv := testServer([]string{"a", "b"}, fx.factory(nil), &retryClock{})
	ctx, cancel := context.WithCancel(context.Background())
	defer stopStartup(t, cancel, srv)

	srv.startAcquisitionRuntimes(ctx)
	first := srv.getState("a").acquisitionRuntime()
	srv.startAcquisitionRuntimes(ctx)
	srv.startAnalysisCoordinators(ctx)
	srv.startAnalysisCoordinators(ctx)
	srv.launchCoordinator(ctx, srv.getState("a"))

	if srv.getState("a").acquisitionRuntime() != first || fx.builds("a") != 1 {
		t.Fatalf("a second start rebuilt cluster a (builds=%d)", fx.builds("a"))
	}
	var coordinators int32
	for _, name := range []string{"a", "b"} {
		state := srv.getState(name)
		state.mu.RLock()
		if state.coordinatorStarted {
			atomic.AddInt32(&coordinators, 1)
		}
		state.mu.RUnlock()
	}
	if coordinators != 2 {
		t.Fatalf("coordinators started = %d, want exactly one per cluster", coordinators)
	}
}

func TestRetryLoggingIsThrottled(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(log.Writer())

	fx := newClusterFixture()
	fx.failBuild("a", errors.New("synthetic outage"))
	clock := &retryClock{}
	srv := testServer([]string{"a", "b"}, fx.factory(nil), clock)
	ctx, cancel := context.WithCancel(context.Background())
	defer stopStartup(t, cancel, srv)
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	untilTrue(t, 10*time.Second, "many failed retries", func() bool { return clock.count() >= 40 })

	failures := strings.Count(logs.String(), "[a] acquisition: client")
	if failures > 2 {
		t.Fatalf("%d log lines for a single persistent failure, want at most 2:\n%s", failures, logs.String())
	}
}
