package acquisition

import (
	"sort"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// HealthReport is a read-only view of one cluster's acquisition health for
// diagnostics. It covers the required kinds only, and carries failure
// categories, never raw errors, endpoints or credentials. Times are zero when
// the event has not happened.
type HealthReport struct {
	LastContact        time.Time
	LastVerification   time.Time // last connectivity probe sent
	LastVerified       time.Time // last probe that succeeded
	VerificationErrors int       // consecutive failed probes
	NextCheck          time.Time
	Failure            Failure
	Kinds              int
	Synced             int // kinds with a completed sync and no failure
	Degraded           []clusterstate.ResourceKind
}

// verification records connectivity probe outcomes (liveness.go). It has
// its own lock so diagnostics never wait on health transitions.
type verification struct {
	mu                 sync.Mutex
	lastAttempt        time.Time
	lastSuccess        time.Time
	consecutiveFailure int
	nextCheck          time.Time
}

func (v *verification) record(err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lastAttempt = time.Now()
	if err != nil {
		v.consecutiveFailure++
		return
	}
	v.lastSuccess, v.consecutiveFailure = v.lastAttempt, 0
}

func (v *verification) schedule(at time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.nextCheck = at
}

// Health reports the runtime's current acquisition health.
func (r *Runtime) Health() HealthReport {
	report := HealthReport{LastContact: r.LastContact(), Failure: r.Failure(), Kinds: len(r.synced)}
	r.verification.mu.Lock()
	report.LastVerification = r.verification.lastAttempt
	report.LastVerified = r.verification.lastSuccess
	report.VerificationErrors = r.verification.consecutiveFailure
	report.NextCheck = r.verification.nextCheck
	r.verification.mu.Unlock()

	r.healthMu.Lock()
	for kind := range r.syncs {
		if r.auxiliary[kind] {
			continue
		}
		if _, degraded := r.degradedKinds[kind]; degraded {
			report.Degraded = append(report.Degraded, kind)
		} else if r.informers[kind].HasSynced() {
			report.Synced++
		}
	}
	r.healthMu.Unlock()
	sort.Slice(report.Degraded, func(i, j int) bool { return report.Degraded[i] < report.Degraded[j] })
	return report
}
