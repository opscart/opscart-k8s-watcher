package acquisition

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
)

// detectWithin is fastLiveness's DetectionBound plus scheduling slack.
var detectWithin = fastLiveness.DetectionBound() + 2*time.Second

// Reproduces the confirmed defect: a cluster whose API stops answering must
// stop reading as trustworthy within the detection bound. Before contact
// verification both cases stayed HEALTHY indefinitely: a refused re-WATCH
// retries inside client-go without reaching WatchErrorHandler, and a silent
// connection reports nothing at all.
func TestOutageBecomesUntrustworthy(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		down func(*fakeAPI)
	}{
		{"established watch closes and reconnects are refused", (*fakeAPI).stop},
		{"connection hangs without delivering events", func(f *fakeAPI) { f.setMode(apiHang) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := newFakeAPI(t)
			rt, _ := startOnAPI(t, api.client(t))
			watchesBefore := api.watches.Load()
			tt.down(api)
			took := untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)
			if got := rt.Failure(); got != FailureUnreachable {
				t.Fatalf("failure = %q, want %q", got, FailureUnreachable)
			}
			t.Logf("detected after %s (bound %s)", took.Round(time.Millisecond), fastLiveness.DetectionBound())
			if api.watches.Load() != watchesBefore {
				t.Fatal("no new watch may reach the server during this outage")
			}
		})
	}
}

// A healthy cluster with no resource changes stays HEALTHY: the absence of
// events never implies an outage, and probes keep confirming contact.
func TestIdleHealthyClusterStaysHealthy(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	rt, _ := startOnAPI(t, api.client(t))
	probesBefore := api.probes.Load()
	deadline := time.Now().Add(3 * fastLiveness.DetectionBound())
	for time.Now().Before(deadline) {
		if got := rt.ClusterState().Latest().Acquisition(); got != clusterstate.AcquisitionHealthy {
			t.Fatalf("idle cluster became %s (failure %q)", got, rt.Failure())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if api.probes.Load() == probesBefore {
		t.Fatal("an idle cluster must confirm contact with probes")
	}
	if age := time.Since(rt.LastContact()); age > fastLiveness.StaleAfter {
		t.Fatalf("last contact %s ago on a healthy cluster", age)
	}
}

// The stopped API comes back on the same address: the runtime recovers on its
// own once the reflectors' watches re-establish, without a restart.
func TestStoppedServerRecoversWhenItReturns(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	rt, _ := startOnAPI(t, api.client(t))
	api.stop()
	untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)
	api.restart(t)
	// client-go's reflector backoff caps near 30s with jitter.
	untilState(t, rt, clusterstate.AcquisitionHealthy, 90*time.Second)
	if got := rt.Failure(); got != FailureNone {
		t.Fatalf("failure = %q after recovery", got)
	}
}

// Contact restored while the informers' streams have not re-established is
// not enough: the cluster stays DEGRADED, labelled as incomplete
// synchronization, until every kind shows its own watch evidence.
func TestRestoredContactAloneDoesNotRestoreTrust(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	rt, _ := startOnAPI(t, api.client(t))
	api.setMode(apiHang)
	untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)

	api.setMode(apiHealthy) // the held watches stay open and silent
	probes := api.probes.Load()
	waitFor(t, 5*time.Second, func() bool { return api.probes.Load() >= probes+3 })
	if got := rt.ClusterState().Latest().Acquisition(); got != clusterstate.AcquisitionDegraded {
		t.Fatalf("acquisition = %s after probes alone succeeded, want DEGRADED", got)
	}
	if got := rt.Failure(); got != FailureUnknown {
		t.Fatalf("failure = %q, want %q while informers resynchronize", got, FailureUnknown)
	}

	api.dropConnections() // reflectors re-WATCH: positive evidence per kind
	untilState(t, rt, clusterstate.AcquisitionHealthy, 30*time.Second)
}

// A credential that stops working is reported in its own category, and the
// cluster recovers without a new client once it works again.
func TestRejectedCredentialDegradesAndRecovers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		mode apiMode
		want Failure
	}{
		{"authentication", apiRejectAuth, FailureAuthentication},
		{"permission", apiRejectPerm, FailurePermission},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := newFakeAPI(t)
			rt, _ := startOnAPI(t, api.client(t))
			api.setMode(tt.mode)
			untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)
			if got := rt.Failure(); got != tt.want {
				t.Fatalf("failure = %q, want %q", got, tt.want)
			}
			api.dropConnections() // re-WATCH and relist are rejected too
			api.setMode(apiHealthy)
			untilState(t, rt, clusterstate.AcquisitionHealthy, 90*time.Second)
		})
	}
}

// failingSource is a token provider that can be switched off.
type failingSource struct{ fail atomic.Bool }

func (s *failingSource) Token(context.Context) (string, error) {
	if s.fail.Load() {
		return "", errors.New("synthetic provider outage")
	}
	return "synthetic-token", nil
}

// A token provider outage fails every request before it is sent, including
// probes; the category is the credential, and recovery needs no new client.
func TestTokenProviderOutageDegradesAndRecovers(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	source := &failingSource{}
	client := api.client(t, func(base http.RoundTripper) http.RoundTripper {
		wrapped, err := clientconfig.NewTokenTransport(base, api.srv.URL, source)
		if err != nil {
			t.Fatal(err)
		}
		return wrapped
	})
	rt, _ := startOnAPI(t, client)
	source.fail.Store(true)
	untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)
	if got := rt.Failure(); got != FailureCredential {
		t.Fatalf("failure = %q, want %q", got, FailureCredential)
	}
	source.fail.Store(false)
	api.dropConnections()
	untilState(t, rt, clusterstate.AcquisitionHealthy, 90*time.Second)
}

// One cluster's outage never changes another cluster's acquisition state.
func TestOutageIsIsolatedToItsCluster(t *testing.T) {
	t.Parallel()
	down, up := newFakeAPI(t), newFakeAPI(t)
	downRT, _ := startOnAPI(t, down.client(t))
	upRT, _ := startOnAPI(t, up.client(t))
	down.stop()
	deadline := time.Now().Add(detectWithin)
	for time.Now().Before(deadline) {
		if got := upRT.ClusterState().Latest().Acquisition(); got != clusterstate.AcquisitionHealthy {
			t.Fatalf("healthy cluster became %s during another cluster's outage", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	untilState(t, downRT, clusterstate.AcquisitionDegraded, time.Second)
}

// Shutdown cancels an in-flight probe at once rather than waiting out its
// timeout, and the verifier exits.
func TestShutdownCancelsConnectivityVerification(t *testing.T) {
	t.Parallel()
	api := newFakeAPI(t)
	rt := NewRuntime("cluster-a", api.client(t))
	rt.SetLiveness(Liveness{Interval: 50 * time.Millisecond, Timeout: time.Minute, StaleAfter: time.Minute})
	ctx, cancel := context.WithCancel(context.Background())
	rt.Start(ctx)
	waitFor(t, 15*time.Second, func() bool { return acquisition(rt) == clusterstate.AcquisitionHealthy })
	// HEALTHY means every LIST synced, not that every WATCH was sent. Hang
	// only once all 16 are open: client-go v0.29 informers send LIST and
	// WATCH with context.TODO(), so a hung one outlives shutdown.
	waitFor(t, 15*time.Second, func() bool { return api.watches.Load() >= 16 })

	api.setMode(apiHang)
	waitFor(t, 5*time.Second, func() bool { return api.hanging.Load() > 0 })
	cancel()
	select {
	case <-rt.verifierDone:
	case <-time.After(5 * time.Second):
		t.Fatal("verifier still running after shutdown")
	}
	waitFor(t, 5*time.Second, func() bool { return api.hanging.Load() == 0 })
}
