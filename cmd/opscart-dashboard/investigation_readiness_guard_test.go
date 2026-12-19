package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func guardHarness(t *testing.T) *execHarness {
	t.Helper()
	return newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("one", 40)})
}

func TestReadinessReviewCollectorContract(t *testing.T) {
	const sentinel = "private-reader-detail"
	for name, result := range map[string]currentLogResult{
		"unsafe outcome":     {outcome: collectOutcome(sentinel)},
		"zero byte signal":   {outcome: collectLines, signals: []logSignal{signal401(35)}},
		"unsupported signal": {outcome: collectUnsupported, bytes: 10, signals: []logSignal{signal401(35)}},
		"empty with bytes":   {outcome: collectEmpty, bytes: 42},
	} {
		t.Run(name, func(t *testing.T) {
			h := guardHarness(t)
			h.reader.log = result
			r := h.run(readinessRequestFixture())
			b, err := json.Marshal(r.presentation())
			if err != nil || strings.Contains(string(b), sentinel) {
				t.Fatal("invalid reader outcome escaped presentation")
			}
			if r.stop != stopViolation || r.final != nil || !r.discarded {
				t.Fatalf("accepted inconsistent result: %s", r.stop)
			}
		})
	}
}

func TestReadinessReviewGuardWindows(t *testing.T) {
	t.Run("events lost", func(t *testing.T) {
		h := guardHarness(t)
		p := *h.scan.readiness
		p.eventsAvailable = false
		h.republish = &p
		r := h.run(readinessRequestFixture())
		noCalls(t, h, r)
		if r.stop != stopPublished {
			t.Fatal(r.stop)
		}
	})
	t.Run("revoked during open", func(t *testing.T) {
		h := guardHarness(t)
		d := h.deps()
		d.reader = func(c string, b *readinessBudget) (readinessReader, bool) {
			h.allow = false
			return h.reader.open(c, b)
		}
		r := executeReadiness(t.Context(), d, readinessRequestFixture())
		if r.stop != stopDenied || h.reader.wire != 0 {
			t.Fatalf("%s requests=%d", r.stop, h.reader.wire)
		}
	})
	t.Run("canceled during final lookup", func(t *testing.T) {
		h := guardHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		d := h.deps()
		prev := d.projection
		d.projection = func(c string) *readinessProjection {
			p := prev(c)
			if h.reader.podCalls == 2 {
				cancel()
			}
			return p
		}
		r := executeReadiness(ctx, d, readinessRequestFixture())
		if r.stop != stopCanceled || r.final != nil || !r.discarded {
			t.Fatalf("stop=%s discarded=%v", r.stop, r.discarded)
		}
	})
}

func TestReadinessReviewAccounting(t *testing.T) {
	for _, phase := range []string{"pre", "read", "post"} {
		t.Run(phase, func(t *testing.T) {
			h := guardHarness(t)
			d := h.deps()
			other := newReadinessBudget(h.limits)
			d.reader = func(c string, b *readinessBudget) (readinessReader, bool) {
				if phase == "pre" {
					return h.reader.open(c, other)
				}
				h.reader.afterPod = func(_ context.Context, n int) {
					if n == 1 && phase == "read" {
						h.reader.budget = other
					}
				}
				reader, ok := h.reader.open(c, b)
				if phase == "post" {
					return &swapAfterRead{h.reader, other}, ok
				}
				return reader, ok
			}
			r := executeReadiness(t.Context(), d, readinessRequestFixture())
			if r.stop != stopViolation || r.final != nil || phase == "pre" && h.reader.logCalls != 0 {
				t.Fatalf("%s calls=%+v", r.stop, h.calls(r))
			}
		})
	}
	t.Run("hard ceilings", func(t *testing.T) {
		h := guardHarness(t)
		h.limits = readinessLimits{10, 20, 1 << 20, time.Minute, time.Second}
		h.run(readinessRequestFixture())
		l := h.reader.budget.limits
		if l.steps > 3 || l.requests > 8 || l.bytes > 256<<10 || l.total > 10*time.Second {
			t.Fatalf("limits %+v", l)
		}
	})
}

type swapAfterRead struct {
	*fakeReader
	other *readinessBudget
}

func (s *swapAfterRead) currentLog(ctx context.Context, r currentLogRequest) currentLogResult {
	got := s.fakeReader.currentLog(ctx, r)
	s.budget = s.other
	return got
}
