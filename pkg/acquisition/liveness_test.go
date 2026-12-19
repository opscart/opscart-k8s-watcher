package acquisition

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/client-go/kubernetes/fake"
)

// scriptedProbe counts calls and fails while err is set.
type scriptedProbe struct {
	calls atomic.Int64
	err   atomic.Value // errBox
}

func (p *scriptedProbe) probe(context.Context) error {
	p.calls.Add(1)
	if b, _ := p.err.Load().(errBox); b.err != nil {
		return b.err
	}
	return nil
}

var errUnreachable = context.DeadlineExceeded

// startScripted starts a synced runtime whose verifier never ticks on its
// own, so each test drives verify directly.
func startScripted(t *testing.T) (*Runtime, *scriptedProbe, context.Context) {
	t.Helper()
	p := &scriptedProbe{}
	p.err.Store(errBox{})
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	rt.probe = p.probe
	rt.SetLiveness(Liveness{Interval: time.Hour, Timeout: time.Second, StaleAfter: 2 * time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt.Start(ctx)
	if !rt.WaitForSync(ctx) {
		t.Fatal("initial sync did not complete")
	}
	return rt, p, ctx
}

func (r *Runtime) setLastContact(at time.Time) { r.lastContact.Store(at.UnixNano()) }

// Recent evidence (a watch, an event, an earlier probe) makes a probe
// unnecessary.
func TestRecentEvidenceSkipsProbe(t *testing.T) {
	rt, p, ctx := startScripted(t)
	rt.noteContact()
	rt.verify(ctx)
	if got := p.calls.Load(); got != 0 {
		t.Fatalf("probe calls = %d, want none", got)
	}
}

// A failed probe while evidence is still recent is a transient: nothing
// changes until evidence has been absent longer than StaleAfter.
func TestTransientProbeFailureIsTolerated(t *testing.T) {
	rt, p, ctx := startScripted(t)
	p.err.Store(errBox{errUnreachable})

	rt.setLastContact(time.Now().Add(-90 * time.Minute)) // older than Interval, newer than StaleAfter
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("acquisition = %s after one transient failure", got)
	}

	rt.setLastContact(time.Now().Add(-3 * time.Hour))
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionDegraded {
		t.Fatalf("acquisition = %s once evidence expired, want DEGRADED", got)
	}
	if got := rt.Failure(); got != FailureUnreachable {
		t.Fatalf("failure = %q", got)
	}
	for kind := range rt.syncs {
		if !isDegraded(rt, kind) {
			t.Fatalf("%s not degraded after contact loss", kind)
		}
	}
}

// A successful probe clears the contact failure but never a kind: each kind
// recovers only through its own watch evidence, and its specific failure
// category is kept.
func TestProbeSuccessNeverRestoresKinds(t *testing.T) {
	rt, p, ctx := startScripted(t)
	rt.markFailure(clusterstate.ResourceNetworkPolicies, FailurePermission)
	p.err.Store(errBox{errUnreachable})
	rt.setLastContact(time.Now().Add(-3 * time.Hour))
	rt.verify(ctx)

	p.err.Store(errBox{})
	rt.setLastContact(time.Now().Add(-3 * time.Hour))
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionDegraded {
		t.Fatalf("acquisition = %s after probe success alone, want DEGRADED", got)
	}
	if got := rt.Failure(); got != FailurePermission {
		t.Fatalf("failure = %q, want the kind's own %q", got, FailurePermission)
	}

	for kind := range rt.syncs {
		rt.watchEstablished(kind)
	}
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("acquisition = %s after every kind re-established, want HEALTHY", got)
	}
}

// Shutdown during a probe is not evidence of an outage.
func TestProbeCanceledByShutdownChangesNothing(t *testing.T) {
	rt, p, _ := startScripted(t)
	p.err.Store(errBox{context.Canceled})
	rt.setLastContact(time.Now().Add(-3 * time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rt.verify(ctx)
	if got := acquisition(rt); got != clusterstate.AcquisitionHealthy {
		t.Fatalf("acquisition = %s after a shutdown-canceled probe", got)
	}
}

// Start is idempotent: a runtime never has two verifiers, so probes never
// overlap.
func TestStartRunsOneVerifier(t *testing.T) {
	var inFlight, peak, calls atomic.Int64
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	rt.probe = func(context.Context) error {
		calls.Add(1)
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		return errors.New("synthetic")
	}
	rt.SetLiveness(Liveness{Interval: time.Millisecond, Timeout: time.Second, StaleAfter: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	rt.Start(ctx)
	rt.Start(ctx)
	waitFor(t, 5*time.Second, func() bool { return calls.Load() >= 20 })
	cancel()
	<-rt.verifierDone
	if got := peak.Load(); got != 1 {
		t.Fatalf("peak concurrent probes = %d, want 1", got)
	}
}

// The default configuration reports an outage within the 90s target.
func TestDefaultDetectionBound(t *testing.T) {
	got := Liveness{}.DetectionBound()
	if got != 56500*time.Millisecond {
		t.Fatalf("default bound = %s, want 56.5s", got)
	}
	if got > 90*time.Second {
		t.Fatalf("default bound %s exceeds the 90s target", got)
	}
}

// Contact evidence never comes from analysis: only acquisition records it.
func TestLastContactIsZeroBeforeEvidence(t *testing.T) {
	rt := NewRuntime("cluster-a", fake.NewSimpleClientset())
	if !rt.LastContact().IsZero() {
		t.Fatal("LastContact must be zero before any evidence")
	}
	rt.ClusterState().Publish()
	if !rt.LastContact().IsZero() {
		t.Fatal("publishing a snapshot must not count as API contact")
	}
}
