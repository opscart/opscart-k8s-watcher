package main

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func liveWith(change func(*corev1.Pod)) livePod {
	pod := readinessPodFixture()
	change(pod)
	return liveFixture(pod)
}

var liveChanges = []struct {
	name     string
	change   func(*corev1.Pod)
	mismatch identityMismatch
}{
	{"uid reuse", func(p *corev1.Pod) { p.UID = "uid-pod-2" }, mismatchPodReplaced},
	{"replaced run", func(p *corev1.Pod) {
		p.Status.ContainerStatuses[0] = runningStatus("app", "containerd://cid-app-2", rat(55), false, 1)
	}, mismatchRunReplaced},
	{"missing container id", func(p *corev1.Pod) { p.Status.ContainerStatuses[0].ContainerID = "" }, mismatchRunReplaced},
	{"contradictory start", func(p *corev1.Pod) {
		p.Status.ContainerStatuses[0].State.Running.StartedAt = metav1.NewTime(rat(1))
	}, mismatchStart},
	{"restart", func(p *corev1.Pod) { p.Status.ContainerStatuses[0].RestartCount = 1 }, mismatchRestarted},
	{"not running", func(p *corev1.Pod) {
		p.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{}}
	}, mismatchNotRunning},
	{"missing status", func(p *corev1.Pod) { p.Status.ContainerStatuses = p.Status.ContainerStatuses[1:] }, mismatchStatusUnknown},
	{"missing container", func(p *corev1.Pod) { p.Spec.Containers = p.Spec.Containers[1:] }, mismatchContainer},
}

// A failed pre-read verification stops before any collector call.
func TestReadinessRacePrecheck(t *testing.T) {
	for _, tc := range liveChanges {
		t.Run(tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.reader.pods = []livePod{liveWith(tc.change)}
			run := h.run(readinessRequestFixture())
			if run.stop != stopPrecheck || run.mismatch != tc.mismatch {
				t.Fatalf("stop %s mismatch %s", run.stop, run.mismatch)
			}
			if c := h.calls(run); c != (calls{1, 1, 0, 1, 1}) || run.outcome != collectSkipped {
				t.Fatalf("calls %+v outcome %s", c, run.outcome)
			}
		})
	}
	for _, outcome := range []liveOutcome{liveNotFound, liveDenied, liveFailed} {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		h.reader.outcome = outcome
		run := h.run(readinessRequestFixture())
		if run.stop != stopPrecheck || h.reader.logCalls != 0 {
			t.Fatalf("%s: stop %s", outcome, run.stop)
		}
	}
}

// A failed post-read verification discards the read: no findings reach the
// planner.
func TestReadinessRacePostcheck(t *testing.T) {
	for _, tc := range liveChanges {
		t.Run(tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.reader.pods = append(h.reader.pods, liveWith(tc.change))
			h.reader.log = linesWith(signal401(35))
			run := h.run(readinessRequestFixture())
			if run.stop != stopPostcheck || run.mismatch != tc.mismatch || !run.discarded || run.final != nil {
				t.Fatalf("stop %s mismatch %s", run.stop, run.mismatch)
			}
			if c := h.calls(run); c != (calls{1, 2, 1, 3, 3}) {
				t.Fatalf("calls %+v", c)
			}
			assertNoExecFindings(t, run)
		})
	}
}

// State the executor does not read from the live pod can change in either
// window: after the pre-read verification (no collector call) or during the
// read (the result is discarded).
func TestReadinessRaceState(t *testing.T) {
	cases := []struct {
		name     string
		change   func(*execHarness)
		stop     readinessStop
		mismatch identityMismatch
	}{
		{"stale", func(h *execHarness) { h.reporting = false }, stopNotReporting, ""},
		{"revoked policy", func(h *execHarness) { h.logs = false }, stopLogsDisabled, ""},
		{"revoked access", func(h *execHarness) { h.allow = false }, stopDenied, ""},
		{"changed episode", func(h *execHarness) {
			h.episode.Reopens = 1
		}, stopEpisodeChanged, ""},
		{"replaced pod published", func(h *execHarness) {
			pod := readinessPodFixture()
			pod.UID = "uid-pod-2"
			h.projection = readinessScan(h.t, rCluster, []*corev1.Pod{pod}, nil).readiness
		}, stopPublished, mismatchPodReplaced},
		{"restart published", func(h *execHarness) {
			pod := readinessPodFixture()
			pod.Status.ContainerStatuses[0].RestartCount = 1
			h.projection = readinessScan(h.t, rCluster, []*corev1.Pod{pod}, nil).readiness
		}, stopPublished, mismatchRestarted},
		{"switched context", func(h *execHarness) {
			h.projection = readinessScan(h.t, "cluster-b", []*corev1.Pod{readinessPodFixture()}, nil).readiness
		}, stopPublished, mismatchContext},
	}
	for _, tc := range cases {
		t.Run("pre-read "+tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.reader.afterPod = func(_ context.Context, n int) {
				if n == 1 {
					tc.change(h)
				}
			}
			run := h.run(readinessRequestFixture())
			if run.stop != tc.stop || run.mismatch != tc.mismatch || run.discarded {
				t.Fatalf("stop %s mismatch %s", run.stop, run.mismatch)
			}
			if c := h.calls(run); c != (calls{1, 1, 0, 1, 1}) {
				t.Fatalf("calls %+v", c)
			}
		})
		t.Run("during read "+tc.name, func(t *testing.T) {
			h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
			h.reader.log = linesWith(signal401(35))
			h.reader.beforeLog = func(context.Context) { tc.change(h) }
			run := h.run(readinessRequestFixture())
			if run.stop != tc.stop || run.mismatch != tc.mismatch || !run.discarded || run.final != nil {
				t.Fatalf("stop %s mismatch %s", run.stop, run.mismatch)
			}
			if c := h.calls(run); c != (calls{1, 2, 1, 3, 3}) {
				t.Fatalf("calls %+v", c)
			}
			assertNoExecFindings(t, run)
		})
	}
}

// Cancellation during the read stops without post-read verification.
func TestReadinessRaceCanceled(t *testing.T) {
	h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.reader.log = linesWith(signal401(35))
	h.reader.beforeLog = func(context.Context) { cancel() }
	run := executeReadiness(ctx, h.deps(), readinessRequestFixture())
	if run.stop != stopCanceled || run.outcome != collectCanceled || !run.discarded || run.final != nil {
		t.Fatalf("stop %s outcome %s", run.stop, run.outcome)
	}
	if c := h.calls(run); c != (calls{1, 1, 1, 1, 1}) {
		t.Fatalf("calls %+v", c)
	}
}

// A read that outlives its own deadline is a timeout, not lost content: the
// reserved time still verifies the run, and the timeout is fed back without
// a second read. A post-read verification that outlives the shared deadline
// discards the read. Durations are short and wait only on context expiry.
func TestReadinessRaceDeadlines(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		h.limits.total, h.limits.verifyReserve = 400*time.Millisecond, 200*time.Millisecond
		h.reader.log = linesWith(signal401(35))
		h.reader.beforeLog = func(ctx context.Context) { <-ctx.Done() }
		run := h.run(readinessRequestFixture())
		if run.stop != stopNotRepeated || run.outcome != collectTimeout || run.final == nil {
			t.Fatalf("stop %s outcome %s", run.stop, run.outcome)
		}
		if _, ok := runObservation(run, "token_request_rejected"); ok {
			t.Fatal("content after the read deadline accepted")
		}
		if c := h.calls(run); c != (calls{1, 2, 1, 2, 2}) {
			t.Fatalf("calls %+v", c)
		}
	})
	t.Run("postcheck", func(t *testing.T) {
		h := newExecHarness(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		h.limits.total, h.limits.verifyReserve = 200*time.Millisecond, 100*time.Millisecond
		h.reader.log = linesWith(signal401(35))
		h.reader.afterPod = func(ctx context.Context, n int) {
			if n == 2 {
				<-ctx.Done()
			}
		}
		run := h.run(readinessRequestFixture())
		if run.stop != stopDeadline || !run.discarded || run.final != nil {
			t.Fatalf("stop %s", run.stop)
		}
		assertNoExecFindings(t, run)
	})
}

// assertNoExecFindings checks that nothing the executor collected supports
// any statement of the run.
func assertNoExecFindings(t *testing.T, run readinessRun) {
	t.Helper()
	a := run.initial
	if run.final != nil {
		a = *run.final
	}
	for _, o := range a.Observations {
		for _, id := range o.Support {
			if strings.HasPrefix(id, logFindingIDPrefix+"exec-") {
				t.Fatalf("collected finding %s used", id)
			}
		}
	}
}
