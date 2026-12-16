package main

import (
	"context"
	"log"
	"math/rand/v2"
	"time"
)

// A cluster whose client cannot be constructed (for example a workload
// identity whose token is not yet projected, or a credential provider that
// is briefly unavailable) is retried on its own, without touching any other
// cluster. Retrying stops as soon as the client is built: from then on
// client-go's informers own reconnects, and credentials renew per request.
const (
	clientRetryInitial = 2 * time.Second
	clientRetryMax     = 2 * time.Minute
	clientRetryJitter  = 0.2
	// A cluster that stays down is reported once, then at most this often.
	clientRetryLogEvery = 5 * time.Minute
)

// clientRetry configures per-cluster retry timing. The zero value uses the
// defaults above; tests substitute small durations and a controllable wait.
type clientRetry struct {
	initial, max time.Duration
	jitter       float64
	// wait blocks for d or until ctx ends, reporting whether the wait
	// completed. nil uses a real timer.
	wait func(ctx context.Context, d time.Duration) bool
}

func (c clientRetry) withDefaults() clientRetry {
	if c.initial <= 0 {
		c.initial = clientRetryInitial
	}
	if c.max <= 0 {
		c.max = clientRetryMax
	}
	if c.jitter <= 0 {
		c.jitter = clientRetryJitter
	}
	if c.wait == nil {
		c.wait = sleepContext
	}
	return c
}

// backoff yields exponentially growing delays, randomized by ±jitter so many
// clusters failing together do not retry in lockstep, and never above max.
type backoff struct {
	cfg     clientRetry
	attempt int
}

func (b *backoff) next() time.Duration {
	d := b.cfg.initial
	for i := 0; i < b.attempt && d < b.cfg.max; i++ {
		d *= 2
	}
	b.attempt++
	d = min(d, b.cfg.max)
	factor := 1 + b.cfg.jitter*(2*rand.Float64()-1)
	return min(time.Duration(float64(d)*factor), b.cfg.max)
}

func (b *backoff) reset() { b.attempt = 0 }

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// retryAcquisition keeps trying to build clusterCtx's client until it
// succeeds or ctx ends, then starts that cluster's analysis coordinator. It
// owns only this cluster: it never reuses another cluster's client or
// credentials, never rebuilds a client that already exists, and ends once
// the informers are running. The goroutine is tracked by backgroundWG so
// shutdown waits for it.
func (srv *server) retryAcquisition(ctx context.Context, clusterCtx string, firstErr error) {
	srv.backgroundWG.Add(1)
	go func() {
		defer srv.backgroundWG.Done()
		name := displayName(clusterCtx)
		b := &backoff{cfg: srv.clientRetry.withDefaults()}
		lastLogged := time.Now()
		lastCategory := classifyClientError(firstErr)
		log.Printf("[%s] acquisition: client unavailable (%s), retrying in the background: %v",
			name, failureLabel(lastCategory), firstErr)
		failures := 1
		for {
			if !b.cfg.wait(ctx, b.next()) {
				return
			}
			err := srv.startAcquisition(ctx, clusterCtx)
			if err == nil {
				log.Printf("[%s] acquisition: client available after %d failed attempt(s)", name, failures)
				b.reset()
				srv.launchCoordinator(ctx, srv.getState(clusterCtx))
				return
			}
			failures++
			category := classifyClientError(err)
			if category != lastCategory || time.Since(lastLogged) >= clientRetryLogEvery {
				log.Printf("[%s] acquisition: client still unavailable (%s) after %d attempts", name, failureLabel(category), failures)
				lastCategory, lastLogged = category, time.Now()
			}
		}
	}()
}

// launchCoordinator starts state's coordinator exactly once. Both the
// startup path and a late-recovering cluster call it; whichever runs first
// wins, so a cluster never gets two coordinators or duplicate analysis
// passes.
func (srv *server) launchCoordinator(ctx context.Context, state *dashboardState) {
	state.mu.Lock()
	coordinator := state.coordinator
	if coordinator == nil || state.coordinatorStarted {
		state.mu.Unlock()
		return
	}
	state.coordinatorStarted = true
	state.mu.Unlock()

	srv.backgroundWG.Add(1)
	go func() {
		defer srv.backgroundWG.Done()
		coordinator.Run(ctx)
	}()
}
