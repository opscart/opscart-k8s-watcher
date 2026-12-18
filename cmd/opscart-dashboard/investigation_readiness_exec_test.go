package main

import (
	"context"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
)

// The same-run pair is already in the evidence: a 503 readiness failure at
// T0+40s and an application-reported 401 at T0+35s. The planner correlates
// them by time only and proposes the identity provider check, which is
// advice. No reader is opened. The executor has no AI dependency at all.
func TestReadinessExecSameRunPairIsAdvice(t *testing.T) {
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	run := h.run(readinessRequestFixture(token401()))

	if run.stop != stopAdvice || run.initial.Next.Check != investigation.CheckIdentityProvider {
		t.Fatalf("stop %s next %#v", run.stop, run.initial.Next)
	}
	noCalls(t, h, run)
	near, ok := runObservation(run, investigation.CodeFailuresProximate)
	if !ok || near.Interval != 5*time.Second || !runHasGap(run, investigation.GapCauseUnverified) {
		t.Fatalf("proximity %#v", near)
	}
	if token, _ := runObservation(run, investigation.CodeTokenRejected); token.Strength != investigation.StrengthReported {
		t.Fatalf("token strength %s", token.Strength)
	}
	if _, ok := runObservation(run, investigation.CodeExpiryReported); ok {
		t.Fatal("401 promoted to expiry")
	}
	if len(h.asked) != 0 || run.usage != (readinessUsage{Steps: 1}) {
		t.Fatalf("asked %v usage %+v", h.asked, run.usage)
	}
}

// The 401 arrives through the one permitted read. The reassessment
// correlates it and proposes the identity check as advice; nothing else is
// executed. A second invocation starts with a fresh budget.
func TestReadinessExecCollectsOnce(t *testing.T) {
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	h.reader.log = linesWith(signal401(35))
	for i := 1; i <= 2; i++ {
		h.ticks = 0
		run := h.run(readinessRequestFixture())
		if run.stop != stopCollected || run.final == nil ||
			run.final.Next.Check != investigation.CheckIdentityProvider {
			t.Fatalf("invocation %d: stop %s", i, run.stop)
		}
		if run.usage != (readinessUsage{Steps: 3, Requests: 3, LogBytes: 4096}) {
			t.Fatalf("invocation %d: usage %+v", i, run.usage)
		}
		if c := h.calls(run); c != (calls{i, 2 * i, i, 3 * i, 3}) {
			t.Fatalf("invocation %d: calls %+v", i, c)
		}
		if !run.observedAt.Equal(rat(45)) || !run.attemptedAt.Equal(rat(61)) ||
			!run.collectedAt.Equal(rat(62)) || !run.final.AssessedAt.Equal(rat(62)) {
			t.Fatalf("times %v %v %v", run.observedAt, run.attemptedAt, run.collectedAt)
		}
		token, _ := runObservation(run, investigation.CodeTokenRejected)
		near, ok := runObservation(run, investigation.CodeFailuresProximate)
		if token.Strength != investigation.StrengthReported || !token.EvidenceAt.Equal(rat(35)) ||
			!token.CollectedAt.Equal(rat(61)) || !ok || near.Interval != 5*time.Second ||
			!runHasGap(run, investigation.GapCauseUnverified) {
			t.Fatalf("token %#v near %#v", token, near)
		}
	}
	req := h.reader.logReqs[0]
	if req != (currentLogRequest{namespace: rNamespace, pod: rPod, container: "app", maxBytes: 256 << 10, attemptedAt: rat(61)}) {
		t.Fatalf("log request %#v", req)
	}
	if h.reader.contexts[0] != rCluster {
		t.Fatalf("reader context %q", h.reader.contexts[0])
	}
	for _, action := range h.asked {
		if action != investigation.CheckCurrentLog {
			t.Fatalf("authorizer asked for %s", action)
		}
	}
}

// Every stop before collection makes no physical request and opens no reader.
func TestReadinessExecStopsWithoutCalls(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Unix(0, 0))
	defer cancel()
	cases := []struct {
		name  string
		setup func(*execHarness, *readinessRequest)
		ctx   context.Context
		stop  readinessStop
		check func(*testing.T, readinessRun)
	}{
		{name: "approval missing", stop: stopApprovalMissing,
			setup: func(h *execHarness, _ *readinessRequest) { h.approved = false },
			check: func(t *testing.T, r readinessRun) {
				if r.initial.Next.Check != investigation.CheckCurrentLog || r.outcome != collectSkipped {
					t.Fatal("plan not returned")
				}
			}},
		{name: "authorization denied", stop: stopDenied,
			setup: func(h *execHarness, _ *readinessRequest) { h.allow = false }},
		{name: "logs disabled", stop: stopAdvice,
			setup: func(h *execHarness, _ *readinessRequest) { h.logs = false },
			check: func(t *testing.T, r readinessRun) {
				if !runHasGap(r, investigation.GapLogsDisabled) || r.initial.Next.Check != investigation.CheckReadinessDep {
					t.Fatal("logs policy ignored")
				}
			}},
		{name: "not reporting", stop: stopNotReporting,
			setup: func(h *execHarness, _ *readinessRequest) { h.reporting = false },
			check: func(t *testing.T, r readinessRun) {
				if r.initial.Stop != investigation.StopStale {
					t.Fatal("planner not told stale")
				}
			}},
		{name: "foreign cluster", stop: stopForeignCluster,
			setup: func(h *execHarness, _ *readinessRequest) {
				h.scan = readinessScan(t, "cluster-b", []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			}},
		{name: "missing status", stop: stopInputRefused,
			setup: func(h *execHarness, _ *readinessRequest) {
				pod := readinessPodFixture()
				pod.Status.ContainerStatuses = pod.Status.ContainerStatuses[:1]
				h.scan = readinessScan(t, rCluster, []*corev1.Pod{pod}, []*corev1.Event{appProbe("e1", 40)})
			}},
		{name: "incomplete coverage", stop: stopInputRefused,
			setup: func(h *execHarness, _ *readinessRequest) {
				p := *h.scan.readiness
				p.pods, p.podsDropped = map[string]readinessPod{}, 1
				h.projection = &p
			},
			check: func(t *testing.T, r readinessRun) {
				if r.report.podsDropped != 1 || r.presentation().Coverage.ClusterPodsDropped != 1 {
					t.Fatal("coverage loss hidden")
				}
			}},
		{name: "prior episode", stop: stopEpisodeChanged,
			setup: func(h *execHarness, _ *readinessRequest) {
				h.episode = investigation.Episode{FirstSeen: rat(50), Reopens: 1}
			}},
		{name: "history missing", stop: stopEpisodeIncomplete,
			setup: func(h *execHarness, _ *readinessRequest) { h.episodeErr = stopEpisodeIncomplete }},
		{name: "unrecognized episode code", stop: stopEpisodeUnavailable,
			setup: func(h *execHarness, _ *readinessRequest) { h.episodeErr = stopCollected }},
		{name: "ambiguous event", stop: stopPlannerDone,
			setup: func(h *execHarness, _ *readinessRequest) {
				pod := readinessPodFixture()
				pod.Status.ContainerStatuses[1].Ready = false
				h.scan = readinessScan(t, rCluster, []*corev1.Pod{pod},
					[]*corev1.Event{kubeletEvent("e1", "", rProbe503, rat(40))})
			},
			check: func(t *testing.T, r readinessRun) {
				if r.initial.Stop != investigation.StopAmbiguous {
					t.Fatal("ambiguity not preserved")
				}
			}},
		{name: "unconfirmed run", stop: stopTargetUnpinned,
			setup: func(h *execHarness, _ *readinessRequest) {
				pod := readinessPodFixture()
				pod.Status.ContainerStatuses[0].ContainerID = ""
				h.scan = readinessScan(t, rCluster, []*corev1.Pod{pod}, []*corev1.Event{appProbe("e1", 40)})
			}},
		{name: "stale before collection", stop: stopPublished,
			setup: func(h *execHarness, _ *readinessRequest) {
				pod := readinessPodFixture()
				pod.UID = "uid-pod-2"
				h.republish = readinessScan(t, rCluster, []*corev1.Pod{pod}, nil).readiness
			},
			check: func(t *testing.T, r readinessRun) {
				if r.mismatch != mismatchPodReplaced {
					t.Fatalf("mismatch %s", r.mismatch)
				}
			}},
		{name: "no collector", stop: stopNoCollector,
			setup: func(h *execHarness, _ *readinessRequest) { h.noReader = true }},
		{name: "steps exhausted", stop: stopBudget,
			setup: func(h *execHarness, _ *readinessRequest) { h.limits.steps = 1 }},
		{name: "no steps", stop: stopBudget,
			setup: func(h *execHarness, _ *readinessRequest) { h.limits.steps = 0 }},
		{name: "requests short", stop: stopBudget,
			setup: func(h *execHarness, _ *readinessRequest) { h.limits.requests = 2 }},
		{name: "bytes exhausted", stop: stopBudget,
			setup: func(h *execHarness, _ *readinessRequest) { h.limits.bytes = 0 }},
		{name: "deadline", stop: stopDeadline, ctx: expired},
		{name: "time below reserve", stop: stopDeadline,
			setup: func(h *execHarness, _ *readinessRequest) { h.limits.verifyReserve = h.limits.total }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			req := readinessRequestFixture()
			if tc.setup != nil {
				tc.setup(h, &req)
			}
			ctx := tc.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			run := executeReadiness(ctx, h.deps(), req)
			if run.stop != tc.stop {
				t.Fatalf("stop %s, want %s", run.stop, tc.stop)
			}
			noCalls(t, h, run)
			if run.final != nil || run.discarded {
				t.Fatal("result without collection")
			}
			if tc.check != nil {
				tc.check(t, run)
			}
		})
	}
}

// Each read outcome stays distinct after verification and feedback.
func TestReadinessExecReadOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		result  currentLogResult
		stop    readinessStop
		gap     investigation.GapCode
		code    investigation.Code
		next    investigation.Check
		fed     bool
		discard bool
	}{
		{name: "denied", result: currentLogResult{outcome: collectDenied}, stop: stopCollected,
			gap: investigation.GapLogDenied, next: investigation.CheckReadinessDep, fed: true},
		{name: "empty", result: currentLogResult{outcome: collectEmpty}, stop: stopCollected,
			code: investigation.CodeLogEmpty, next: investigation.CheckReadinessDep, fed: true},
		{name: "timeout", result: currentLogResult{outcome: collectTimeout}, stop: stopNotRepeated,
			gap: investigation.GapLogTimeout, next: investigation.CheckCurrentLog, fed: true},
		{name: "truncated", result: currentLogResult{outcome: collectTruncated, bytes: 256 << 10},
			stop: stopCollected, next: investigation.CheckReadinessDep, fed: true},
		{name: "lines without signals", result: linesWith(), stop: stopCollected,
			next: investigation.CheckReadinessDep, fed: true},
		{name: "unsupported", result: currentLogResult{outcome: collectUnsupported}, stop: stopNoEvidence},
		{name: "failed", result: currentLogResult{outcome: collectFailed}, stop: stopNoEvidence},
		{name: "signals on empty", stop: stopViolation, discard: true,
			result: currentLogResult{outcome: collectEmpty, signals: []logSignal{signal401(35)}}},
		{name: "executor outcome", result: currentLogResult{outcome: collectSkipped}, stop: stopViolation, discard: true},
		{name: "too many signals", stop: stopViolation, discard: true,
			result: linesWith(make([]logSignal, readinessMaxSignals+1)...)},
		{name: "bytes over request", result: currentLogResult{outcome: collectLines, bytes: 256<<10 + 1},
			stop: stopViolation, discard: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.reader.log = tc.result
			run := h.run(readinessRequestFixture())
			if run.stop != tc.stop || run.outcome != tc.result.outcome || run.discarded != tc.discard {
				t.Fatalf("stop %s outcome %s discarded %v", run.stop, run.outcome, run.discarded)
			}
			if (run.final != nil) != tc.fed {
				t.Fatalf("fed back %v", run.final != nil)
			}
			if c := h.calls(run); c.log != 1 || c.wire != c.requests {
				t.Fatalf("calls %+v", c)
			}
			if tc.discard && h.reader.podCalls != 1 {
				t.Fatal("violating result verified")
			}
			if !tc.fed {
				return
			}
			if tc.gap != "" && !runHasGap(run, tc.gap) {
				t.Fatalf("gap %s missing", tc.gap)
			}
			if _, ok := runObservation(run, tc.code); tc.code != "" && !ok {
				t.Fatalf("observation %s missing", tc.code)
			}
			if run.final.Next == nil || run.final.Next.Check != tc.next {
				t.Fatalf("next %#v", run.final.Next)
			}
		})
	}
}

// A token signal of another kind or with an unknown expiry is dropped and
// counted; a stated expiry stays the application's report.
func TestReadinessExecSignals(t *testing.T) {
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	stated := signal401(35)
	stated.expiry = investigation.ExpiryReported
	odd := signal401(36)
	odd.expiry = "guessed"
	other := signal401(37)
	other.kind = investigation.KindRunbook
	h.reader.log = linesWith(stated, odd, other)
	run := h.run(readinessRequestFixture())
	if run.stop != stopCollected || run.unsupported != 2 {
		t.Fatalf("stop %s unsupported %d", run.stop, run.unsupported)
	}
	expiry, ok := runObservation(run, investigation.CodeExpiryReported)
	if !ok || expiry.Strength != investigation.StrengthReported {
		t.Fatalf("expiry %#v", expiry)
	}
}

// The unnamed dashboard context reaches every state function and the reader
// as "", and the read's findings are bound to it explicitly. A context named
// ":" is passed raw, never as its planner key.
func TestReadinessExecRawContexts(t *testing.T) {
	for _, cluster := range []string{"", ":"} {
		h := newExecHarness(t, cluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		h.reader.log = linesWith(signal401(35))
		req := readinessRequestFixture()
		req.cluster = cluster
		run := h.run(req)
		if run.stop != stopCollected || runHasGap(run, investigation.GapUnknownCluster) {
			t.Fatalf("%q: stop %s", cluster, run.stop)
		}
		if _, ok := runObservation(run, investigation.CodeFailuresProximate); !ok {
			t.Fatalf("%q: bound finding lost", cluster)
		}
		for _, c := range append(h.contexts, h.reader.contexts...) {
			if c != cluster {
				t.Fatalf("%q: planner key %q leaked to a client or store", cluster, c)
			}
		}
	}
}

// Attribution limits survive execution. A 401 bound by time only is not
// correlated and no read is made; a sidecar's 401 never supports the app's
// probe; a pod-scoped probe stays ambiguous even when the planner itself
// supplies the only unready container as a read target.
func TestReadinessExecAttribution(t *testing.T) {
	t.Run("time-only 401", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		f := token401()
		f.containerID = ""
		run := h.run(readinessRequestFixture(f))
		if run.stop != stopAdvice || !runHasGap(run, investigation.GapRunUnconfirmed) {
			t.Fatalf("stop %s", run.stop)
		}
		if _, ok := runObservation(run, investigation.CodeFailuresProximate); ok {
			t.Fatal("time-only 401 correlated")
		}
		noCalls(t, h, run)
	})
	t.Run("sidecar 401", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		f := token401()
		f.container, f.containerID = "proxy", "containerd://cid-proxy-1"
		run := h.run(readinessRequestFixture(f))
		if run.stop != stopCollected || h.reader.logReqs[0].container != "app" ||
			!runHasGap(run, investigation.GapOtherContainer) {
			t.Fatalf("stop %s", run.stop)
		}
		if _, ok := runObservation(run, investigation.CodeFailuresProximate); ok {
			t.Fatal("sidecar 401 correlated")
		}
	})
	t.Run("pod-scoped probe", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()},
			[]*corev1.Event{kubeletEvent("e1", "", rProbe503, rat(40))})
		h.reader.log = linesWith(signal401(35))
		run := h.run(readinessRequestFixture())
		if run.final == nil || run.final.Stop != investigation.StopAmbiguous || h.reader.logReqs[0].container != "app" {
			t.Fatalf("stop %s", run.stop)
		}
		if _, ok := runObservation(run, investigation.CodeFailuresProximate); ok {
			t.Fatal("pod-scoped probe attributed")
		}
	})
}

// Exclusions and cluster-wide coverage gaps from the adapter are kept beside
// the result and labelled by scope.
func TestReadinessExecCoverage(t *testing.T) {
	other := appProbe("x1", 30)
	other.InvolvedObject.UID = "uid-elsewhere"
	live := kubeletEvent("l1", "spec.containers{app}", "Liveness probe failed: down", rat(30))
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()},
		[]*corev1.Event{appProbe("e1", 40), other, live})
	run := h.run(readinessRequestFixture())
	c := run.presentation().Coverage
	if run.stop != stopCollected || c.ClusterUnjoinedEvents != 1 || c.PodLiveness != 1 {
		t.Fatalf("stop %s coverage %+v", run.stop, c)
	}
}
