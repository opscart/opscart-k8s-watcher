package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
)

// execHarness drives executeReadiness over a real synthetic scan. Every
// dependency reads harness fields at call time, so a hook can change state
// between the executor's checks. Times come from an explicit clock that
// advances one second per reading, starting at T0+60s.
type execHarness struct {
	t          *testing.T
	scan       *clusterScan
	projection *readinessProjection // currently published; nil uses scan
	republish  *readinessProjection // published after the first lookup, if set
	lookups    int
	reporting  bool
	logs       bool
	allow      bool
	approved   bool // false leaves the authorizer nil
	episode    investigation.Episode
	episodeErr readinessStop // what the episode source reports instead of an episode
	reader     *fakeReader
	noReader   bool
	limits     readinessLimits
	ticks      int

	asked    []investigation.Check
	contexts []string // raw contexts passed to state functions
}

func newExecHarness(t *testing.T, cluster string, pods []*corev1.Pod, events []*corev1.Event) *execHarness {
	t.Helper()
	pod := readinessPodFixture()
	if len(pods) > 0 {
		pod = pods[0]
	}
	h := &execHarness{t: t, scan: readinessScan(t, cluster, pods, events), reporting: true,
		logs: true, allow: true, approved: true, episode: investigation.Episode{FirstSeen: rat(40)},
		limits: defaultReadinessLimits}
	h.reader = &fakeReader{t: t, pods: []livePod{liveFixture(pod)}, log: currentLogResult{outcome: collectEmpty}}
	return h
}

func (h *execHarness) deps() readinessDeps {
	d := readinessDeps{
		clock: func() time.Time { h.ticks++; return rat(59 + h.ticks) },
		reporting: func(c string) bool {
			h.contexts = append(h.contexts, c)
			return h.reporting
		},
		logsAllowed: func() bool { return h.logs },
		projection: func(c string) *readinessProjection {
			h.contexts = append(h.contexts, c)
			if h.lookups++; h.lookups > 1 && h.republish != nil {
				return h.republish
			}
			if h.projection != nil {
				return h.projection
			}
			return h.scan.readiness
		},
		episode: func(c, fingerprint string) (investigation.Episode, readinessStop) {
			h.contexts = append(h.contexts, c)
			if fingerprint != rFingerprint {
				h.t.Errorf("episode lookup with fingerprint %q", fingerprint)
			}
			return h.episode, h.episodeErr
		},
		limits: h.limits,
	}
	if h.approved {
		d.authorize = func(action investigation.Check, pin readinessPin) bool {
			h.asked = append(h.asked, action)
			return h.allow && action == investigation.CheckCurrentLog
		}
	}
	if !h.noReader {
		d.reader = h.reader.open
	}
	return d
}

func (h *execHarness) run(req readinessRequest) readinessRun {
	h.t.Helper()
	return executeReadiness(context.Background(), h.deps(), req)
}

// liveFixture is a live GET of pod, projected the way a scan projects it.
func liveFixture(pod *corev1.Pod) livePod {
	containers, _ := readinessContainers(pod)
	return livePod{uid: string(pod.UID), containers: containers}
}

// fakeReader models one authorized client. Each call sends 1+retries[call]
// physical attempts through the budget, as a transport would; a refused
// attempt ends the call without reaching the fake API server.
type fakeReader struct {
	t         *testing.T
	budget    *readinessBudget
	pods      []livePod // successive live lookups; the last repeats
	outcome   liveOutcome
	log       currentLogResult
	retries   map[string]int // "pod" or "log"
	beforeLog func(ctx context.Context)
	afterPod  func(ctx context.Context, n int)

	opened   int
	contexts []string
	podCalls int
	logCalls int
	wire     int // attempts that reached the fake API server
	logReqs  []currentLogRequest
}

func (f *fakeReader) open(context string, budget *readinessBudget) (readinessReader, bool) {
	f.opened++
	f.contexts = append(f.contexts, context)
	f.budget = budget
	return f, true
}

func (f *fakeReader) send(call string) bool {
	for range 1 + f.retries[call] {
		if err := f.budget.attempt(); err != nil {
			return false
		}
		f.wire++
	}
	return true
}

func (f *fakeReader) livePod(ctx context.Context, namespace, name string) (livePod, liveOutcome) {
	f.podCalls++
	n := f.podCalls
	if namespace != rNamespace || name != rPod {
		f.t.Errorf("live lookup of %s/%s", namespace, name)
	}
	if ctx.Err() != nil || !f.send("pod") {
		return livePod{}, liveFailed
	}
	pod := f.pods[min(n, len(f.pods))-1]
	if f.afterPod != nil {
		f.afterPod(ctx, n)
	}
	if f.outcome != "" {
		return livePod{}, f.outcome
	}
	return pod, liveFound
}

func (f *fakeReader) currentLog(ctx context.Context, req currentLogRequest) currentLogResult {
	f.logCalls++
	f.logReqs = append(f.logReqs, req)
	if f.beforeLog != nil {
		f.beforeLog(ctx)
	}
	if ctx.Err() != nil || !f.send("log") {
		return currentLogResult{outcome: collectFailed}
	}
	return f.log
}

// calls is the physical request and reader call accounting of one run.
type calls struct{ opened, pod, log, wire, requests int }

func (h *execHarness) calls(run readinessRun) calls {
	return calls{h.reader.opened, h.reader.podCalls, h.reader.logCalls, h.reader.wire, run.usage.Requests}
}

// signal401 is a structured token failure the classifier found in the read,
// timed seconds after T0.
func signal401(seconds int) logSignal {
	return logSignal{kind: investigation.KindTokenFailure, lineAt: rat(seconds), status: 401}
}

func linesWith(signals ...logSignal) currentLogResult {
	return currentLogResult{outcome: collectLines, bytes: 4096, signals: signals}
}

func runHasGap(run readinessRun, code investigation.GapCode) bool {
	a := run.initial
	if run.final != nil {
		a = *run.final
	}
	return slices.ContainsFunc(a.Gaps, func(g investigation.Gap) bool { return g.Code == code })
}

func runObservation(run readinessRun, code investigation.Code) (investigation.Observation, bool) {
	a := run.initial
	if run.final != nil {
		a = *run.final
	}
	return readinessObservation(a, code)
}

// noCalls asserts that nothing was opened and nothing reached the wire.
func noCalls(t *testing.T, h *execHarness, run readinessRun) {
	t.Helper()
	if c := h.calls(run); c != (calls{}) {
		t.Fatalf("stop %s made calls %+v", run.stop, c)
	}
}
