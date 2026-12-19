package acquisition

import (
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

var errRefused = &net.OpError{Op: "dial", Net: "tcp",
	Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}

// refuseWatches fails WATCH requests for one resource with a connection
// refusal, the way an unreachable endpoint does, before they leave the
// client. Every other request passes through.
type refuseWatches struct {
	base     http.RoundTripper
	resource atomic.Value // string; empty refuses nothing
}

func (r *refuseWatches) RoundTrip(req *http.Request) (*http.Response, error) {
	res, _ := r.resource.Load().(string)
	if res != "" && req.URL.Query().Get("watch") == "true" && strings.HasSuffix(req.URL.Path, "/"+res) {
		return nil, errRefused
	}
	return r.base.RoundTrip(req)
}

// One kind's re-WATCH keeps failing with an error client-go retries inside
// its watch loop (HTTP 429, connection refused) while every other kind keeps
// reporting and the API answers probes. That kind must turn the cluster
// DEGRADED within the detection bound, alone, and recover on its own.
func TestRetriedWatchFailureOfOneKindDegradesAndRecovers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		want Failure
		fail func(*fakeAPI, *refuseWatches)
		heal func(*fakeAPI, *refuseWatches)
	}{
		{"HTTP 429", FailureUnknown,
			func(f *fakeAPI, _ *refuseWatches) { f.throttled.Store("pods") },
			func(f *fakeAPI, _ *refuseWatches) { f.throttled.Store("") }},
		{"connection refused", FailureUnreachable,
			func(_ *fakeAPI, r *refuseWatches) { r.resource.Store("pods") },
			func(_ *fakeAPI, r *refuseWatches) { r.resource.Store("") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := newFakeAPI(t)
			refuse := &refuseWatches{}
			refuse.resource.Store("")
			rt, _ := startOnAPI(t, api.client(t, func(base http.RoundTripper) http.RoundTripper {
				refuse.base = base
				return refuse
			}))
			tt.fail(api, refuse)
			api.dropConnections() // every kind re-WATCHes; only pods fails
			untilState(t, rt, clusterstate.AcquisitionDegraded, detectWithin)
			if got := rt.Failure(); got != tt.want {
				t.Fatalf("failure = %q, want %q", got, tt.want)
			}
			for kind := range rt.syncs {
				if isDegraded(rt, kind) != (kind == clusterstate.ResourcePods) {
					t.Fatalf("%s degraded = %v; only Pods may be", kind, isDegraded(rt, kind))
				}
			}
			if age := time.Since(rt.LastContact()); age > fastLiveness.StaleAfter {
				t.Fatalf("contact lost (%s ago): the outage must be attributed to Pods alone", age)
			}
			tt.heal(api, refuse)
			// client-go's watch backoff caps near 30s with jitter.
			untilState(t, rt, clusterstate.AcquisitionHealthy, 90*time.Second)
		})
	}
}

var errThrottled = apierrors.NewTooManyRequests("synthetic throttle", 1)

// backdate makes kind's current run of WATCH failures older than StaleAfter.
func (r *Runtime) backdate(kind clusterstate.ResourceKind) {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	wf := r.watchFailing[kind]
	wf.since = time.Now().Add(-r.liveness.StaleAfter - time.Second)
	r.watchFailing[kind] = wf
}

// Recovery evidence is strictly per kind, on both failure paths: one kind's
// successful WATCH never clears another kind's outstanding failure or its
// category, and the cluster stays DEGRADED until every kind has recovered.
func TestOneKindRecoveryNeverClearsAnother(t *testing.T) {
	t.Run("failed LIST", func(t *testing.T) {
		rt, _, _ := startScripted(t)
		rt.markFailure(clusterstate.ResourcePods, FailurePermission)
		rt.markFailure(clusterstate.ResourceNodes, FailureAuthentication)
		rt.watchResult(clusterstate.ResourcePods, nil)
		if !isDegraded(rt, clusterstate.ResourceNodes) || isDegraded(rt, clusterstate.ResourcePods) {
			t.Fatal("Pods' recovery must clear Pods alone")
		}
		if got := rt.Failure(); got != FailureAuthentication {
			t.Fatalf("failure = %q, want Nodes' own %q", got, FailureAuthentication)
		}
		if got := acquisition(rt); got != clusterstate.AcquisitionDegraded {
			t.Fatalf("acquisition = %s with Nodes still failing", got)
		}
	})

	t.Run("persistently failing WATCH", func(t *testing.T) {
		rt, _, ctx := startScripted(t)
		rt.watchResult(clusterstate.ResourcePods, errRefused)
		rt.watchResult(clusterstate.ResourceNodes, errThrottled)
		rt.backdate(clusterstate.ResourcePods)
		rt.backdate(clusterstate.ResourceNodes)
		rt.verify(ctx)
		if !isDegraded(rt, clusterstate.ResourcePods) || !isDegraded(rt, clusterstate.ResourceNodes) {
			t.Fatal("both persistently failing kinds must be degraded")
		}

		rt.watchResult(clusterstate.ResourcePods, nil)
		rt.verify(ctx)
		if isDegraded(rt, clusterstate.ResourcePods) || !isDegraded(rt, clusterstate.ResourceNodes) {
			t.Fatal("Pods' recovery must clear Pods alone")
		}
		if got := rt.Failure(); got != FailureUnknown {
			t.Fatalf("failure = %q, want Nodes' %q", got, FailureUnknown)
		}
		if got := acquisition(rt); got != clusterstate.AcquisitionDegraded {
			t.Fatalf("acquisition = %s with Nodes still failing", got)
		}

		rt.watchResult(clusterstate.ResourceNodes, nil)
		rt.verify(ctx)
		if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
			t.Fatalf("acquisition = %s after every kind recovered", got)
		}
	})
}

// A run of WATCH failures shorter than StaleAfter is a transient, and any
// success ends the run: a later failure starts a new one.
func TestTransientWatchFailureIsTolerated(t *testing.T) {
	rt, _, ctx := startScripted(t)
	rt.watchResult(clusterstate.ResourcePods, errThrottled)
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("acquisition = %s after one recent failure", got)
	}
	rt.backdate(clusterstate.ResourcePods)
	rt.watchResult(clusterstate.ResourcePods, nil)
	rt.watchResult(clusterstate.ResourcePods, errThrottled)
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("acquisition = %s: a success must restart the failure run", got)
	}
}
