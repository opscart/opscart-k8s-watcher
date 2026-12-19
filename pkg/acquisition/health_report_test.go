package acquisition

import (
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// Health reports probe outcomes, per-kind state and the next check, and
// never more than a failure category.
func TestHealthReportsVerificationAndKinds(t *testing.T) {
	rt, p, ctx := startScripted(t)
	h := rt.Health()
	if h.Kinds == 0 || h.Synced != h.Kinds || len(h.Degraded) != 0 {
		t.Fatalf("synced runtime: %+v", h)
	}
	if !h.NextCheck.After(time.Now()) {
		t.Fatal("the next scheduled verification must be reported")
	}

	rt.lastContact.Store(time.Now().Add(-3 * time.Hour).UnixNano()) // no recent evidence
	p.err.Store(errBox{errRefused})
	rt.verify(ctx)
	rt.verify(ctx)
	h = rt.Health()
	if h.VerificationErrors != 2 || h.LastVerification.IsZero() || !h.LastVerified.IsZero() {
		t.Fatalf("after two failed probes: %+v", h)
	}
	if h.Failure != FailureUnreachable || h.Synced != 0 || len(h.Degraded) != h.Kinds {
		t.Fatalf("lost contact must degrade every kind: %+v", h)
	}
	for i := 1; i < len(h.Degraded); i++ {
		if h.Degraded[i-1] >= h.Degraded[i] {
			t.Fatalf("degraded kinds not sorted: %v", h.Degraded)
		}
	}

	p.err.Store(errBox{})
	rt.verify(ctx)
	rt.watchResult(clusterstate.ResourcePods, nil)
	h = rt.Health()
	if h.VerificationErrors != 0 || h.LastVerified.IsZero() {
		t.Fatalf("a successful probe must reset the failure count: %+v", h)
	}
	if h.Synced != 1 || len(h.Degraded) != h.Kinds-1 {
		t.Fatalf("only Pods re-established its watch: %+v", h)
	}
}
