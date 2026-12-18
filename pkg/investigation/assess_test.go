package investigation

import (
	"context"
	"slices"
	"testing"
	"time"
)

type scenario struct {
	name   string
	in     Input
	codes  []Code    // exact observations, in order
	forbid []Code    // conclusions that must not appear
	gaps   []GapCode // exact gap codes, any order
	next   Check     // empty when no step is proposed
	on     string    // container the next check targets
	by     []string  // exact support of the next check
	stop   StopReason
}

func input(edit func(*Input), evidence ...Evidence) Input {
	in := baseInput(evidence...)
	if edit != nil {
		edit(&in)
	}
	return in
}

var (
	assertion = []Code{CodeExpiryReported, CodeExpirySimulated, CodeFailuresProximate}
	podState  = []Code{CodeRunningUnready, CodeProbeFailed}
	// Every current log proposal cites the probe event and the pod status that
	// shows the container running with a known run.
	readBy = []string{"ev-probe", "pod-status"}
)

func plus(base []Code, more ...Code) []Code { return append(slices.Clone(base), more...) }

func ambiguousPod(in *Input) { in.Pod.Containers[1].Ready = false }

func noFieldPath(ev *Evidence) { ev.Container = "" }

func appOnly(in *Input) { in.Pod.Containers = in.Pod.Containers[:1] }

func TestAssessReadinessProbe(t *testing.T) {
	correlated := plus(podState, CodeTokenRejected, CodeFailuresProximate)
	for _, tc := range []scenario{{
		name: "probe before log analysis", in: input(nil, probe()),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name:  "empty current log is not requested again",
		in:    input(nil, probe(), logRead(ReadEmpty)),
		codes: plus(podState, CodeLogEmpty), forbid: assertion,
		next: CheckReadinessDep, on: "app", by: []string{"ev-log", "ev-probe"}, stop: StopProposed,
	}, {
		name: "analyzed log without token failure", in: input(nil, probe(), logRead(ReadLines)),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name:  "same-run token 401 near probe failure",
		in:    input(nil, probe(), logRead(ReadLines), token(ExpiryNone)),
		codes: correlated, forbid: []Code{CodeExpiryReported, CodeExpirySimulated},
		gaps: []GapCode{GapCauseUnverified},
		next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
		stop: StopProposed,
	}, {
		name:   "explicit expiry is an application report",
		in:     input(nil, probe(), token(ExpiryReported)),
		codes:  plus(podState, CodeTokenRejected, CodeExpiryReported, CodeFailuresProximate),
		forbid: []Code{CodeExpirySimulated}, gaps: []GapCode{GapCauseUnverified},
		next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
		stop: StopProposed,
	}, {
		name:   "simulated expiry stays simulated",
		in:     input(nil, probe(), token(ExpirySimulated)),
		codes:  plus(podState, CodeTokenRejected, CodeExpirySimulated, CodeFailuresProximate),
		forbid: []Code{CodeExpiryReported}, gaps: []GapCode{GapCauseUnverified},
		next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
		stop: StopProposed,
	}, {
		name: "documentation alone", in: input(nil, probe(), runbook()),
		codes:  []Code{CodeDependencyDoc, CodeRunningUnready, CodeProbeFailed},
		forbid: plus(assertion, CodeTokenRejected),
		next:   CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name:   "documentation cited after empty log",
		in:     input(nil, probe(), runbook(), logRead(ReadEmpty)),
		codes:  []Code{CodeDependencyDoc, CodeRunningUnready, CodeProbeFailed, CodeLogEmpty},
		forbid: assertion, next: CheckReadinessDep, on: "app",
		by: []string{"ev-log", "ev-probe", "rb-1"}, stop: StopProposed,
	}, {
		name:  "unversioned runbook documents nothing",
		in:    input(nil, probe(), with(runbook(), func(e *Evidence) { e.Version = "" })),
		codes: podState, forbid: []Code{CodeDependencyDoc},
		gaps: []GapCode{GapRunbookMismatch},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "sidecar 401 does not support app",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.Container, e.ContainerID = "proxy", "cid-proxy-1"
		})),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapOtherContainer},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		// Changed in the INV-1 review: one unready container is a read candidate,
		// not proof that a fieldPath-less event belongs to it.
		name:  "missing fieldPath with one unready container is a candidate",
		in:    input(nil, with(probe(), noFieldPath)),
		codes: []Code{CodeProbeFailed, CodeRunningUnready}, forbid: assertion,
		gaps: []GapCode{GapUnattributed},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name:   "candidate 401 is not correlated with a pod-scoped event",
		in:     input(nil, with(probe(), noFieldPath), token(ExpiryNone)),
		codes:  []Code{CodeProbeFailed, CodeRunningUnready, CodeTokenRejected},
		forbid: assertion, gaps: []GapCode{GapUnattributed}, stop: StopAmbiguous,
	}, {
		name:  "missing fieldPath in a single-container pod",
		in:    input(appOnly, with(probe(), noFieldPath), token(ExpiryNone)),
		codes: correlated, gaps: []GapCode{GapCauseUnverified},
		next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
		stop: StopProposed,
	}, {
		name:  "missing fieldPath with ambiguous containers",
		in:    input(ambiguousPod, with(probe(), noFieldPath), token(ExpiryNone)),
		codes: []Code{CodeProbeFailed}, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapUnattributed, GapUnattributed}, stop: StopAmbiguous,
	}, {
		name: "operator selection chooses a read target only",
		in: input(func(in *Input) { ambiguousPod(in); in.Selected = "app" },
			with(probe(), noFieldPath)),
		codes: []Code{CodeProbeFailed, CodeRunningUnready}, forbid: assertion,
		gaps: []GapCode{GapUnattributed},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "operator selection does not attribute the probe afterwards",
		in: input(func(in *Input) { ambiguousPod(in); in.Selected = "app" },
			with(probe(), noFieldPath), token(ExpiryNone)),
		codes:  []Code{CodeProbeFailed, CodeRunningUnready, CodeTokenRejected},
		forbid: assertion, gaps: []GapCode{GapUnattributed}, stop: StopAmbiguous,
	}, {
		name: "unknown operator selection is not replaced",
		in: input(func(in *Input) { in.Selected = "worker" },
			with(probe(), noFieldPath)),
		codes: []Code{CodeProbeFailed}, forbid: assertion,
		gaps: []GapCode{GapNoSelection, GapUnattributed}, stop: StopAmbiguous,
	}, {
		name: "probe from replaced pod",
		in:   input(nil, with(probe(), func(e *Evidence) { e.PodUID = "uid-0" })),
		gaps: []GapCode{GapNoProbe, GapReplacedPod}, stop: StopNoSupport,
	}, {
		name: "token from replaced pod",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.PodUID = "uid-0"
		})),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapReplacedPod},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "token from previous run after a restart",
		in: input(func(in *Input) {
			in.Pod.Containers[0].Run = Run{ContainerID: "cid-app-2", StartedAt: at(20),
				Restarts: 1, RestartsKnown: true}
		}, probe(), token(ExpiryNone)),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapPreviousRun},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "probe before current run start",
		in: input(func(in *Input) { in.Pod.Containers[0].Run.StartedAt = at(45) },
			probe()),
		gaps: []GapCode{GapNoProbe, GapPreviousRun}, stop: StopNoSupport,
	}, {
		name: "token from prior episode",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.Episode = Episode{FirstSeen: at(-3600), Reopens: 0}
		})),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapPriorEpisode},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "probe from prior episode of a reopened incident",
		in: input(func(in *Input) { in.Scope.Episode.Reopens = 1 },
			with(probe(), func(e *Evidence) { e.Episode = episode() })),
		gaps: []GapCode{GapNoProbe, GapPriorEpisode}, stop: StopNoSupport,
	}, {
		name: "token with unknown run and timestamp",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.ContainerID, e.At = "", time.Time{}
		})),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapUnknownRun},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "same-run token with unknown timestamp",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.At = time.Time{}
		})),
		codes: plus(podState, CodeTokenRejected), forbid: assertion,
		gaps: []GapCode{GapUnknownTime},
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name:  "outside configured window",
		in:    input(func(in *Input) { in.Window = 2 * time.Second }, probe(), token(ExpiryNone)),
		codes: plus(podState, CodeTokenRejected), forbid: assertion,
		gaps: []GapCode{GapOutsideWindow},
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name:  "window not configured",
		in:    input(func(in *Input) { in.Window = 0 }, probe(), token(ExpiryNone)),
		codes: plus(podState, CodeTokenRejected), forbid: assertion,
		gaps: []GapCode{GapWindowUnset},
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name:  "missing history permits local assessment",
		in:    input(func(in *Input) { in.Scope.Episode = Episode{} }, probe(), token(ExpiryNone)),
		codes: correlated, gaps: []GapCode{GapCauseUnverified, GapHistoryMissing},
		next: CheckIdentityProvider, on: "app", by: []string{"ev-probe", "ev-token"},
		stop: StopProposed,
	}, {
		name: "missing history prevents cross-episode reuse",
		in: input(func(in *Input) { in.Scope.Episode = Episode{} }, probe(),
			with(token(ExpiryNone), func(e *Evidence) { e.Episode = episode() })),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapHistoryMissing, GapHistoryMissing},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name:  "logs disabled",
		in:    input(func(in *Input) { in.Access.LogsDisabled = true }, probe()),
		codes: podState, forbid: assertion, gaps: []GapCode{GapLogsDisabled},
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name: "denied log read is not retried", in: input(nil, probe(), logRead(ReadDenied)),
		codes: podState, forbid: assertion, gaps: []GapCode{GapLogDenied},
		next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed,
	}, {
		name: "log read timeout is not staleness", in: input(nil, probe(), logRead(ReadTimeout)),
		codes: podState, forbid: assertion, gaps: []GapCode{GapLogTimeout},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}, {
		name: "stale acquisition",
		in: input(func(in *Input) { in.Access.Stale = true }, probe(),
			token(ExpiryNone)),
		gaps: []GapCode{GapStale}, stop: StopStale,
	}, {
		name:  "exhausted budget reports without proposing",
		in:    input(func(in *Input) { in.Budget = 0 }, probe(), token(ExpiryNone)),
		codes: correlated, gaps: []GapCode{GapCauseUnverified}, stop: StopBudget,
	}, {
		name: "evidence without cluster",
		in: input(nil, probe(), with(token(ExpiryNone), func(e *Evidence) {
			e.Cluster = ""
		})),
		codes: podState, forbid: plus(assertion, CodeTokenRejected),
		gaps: []GapCode{GapUnknownCluster},
		next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed,
	}} {
		t.Run(tc.name, func(t *testing.T) { check(t, tc) })
	}
}

// check runs one scenario and asserts its exact result.
func check(t *testing.T, tc scenario) {
	t.Helper()
	out, err := Assess(context.Background(), tc.in)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, tc.in, out)
	if got := codes(out); !slices.Equal(got, tc.codes) {
		t.Errorf("observations = %v, want %v", got, tc.codes)
	}
	for _, c := range tc.forbid {
		if _, ok := find(out, c); ok {
			t.Errorf("forbidden conclusion %s", c)
		}
	}
	want := slices.Clone(tc.gaps)
	slices.Sort(want)
	if got := gapCodes(out); !slices.Equal(got, want) {
		t.Errorf("gaps = %v, want %v", got, want)
	}
	if out.Stop != tc.stop {
		t.Errorf("stop = %s, want %s", out.Stop, tc.stop)
	}
	if tc.next == "" {
		if out.Next != nil {
			t.Errorf("unexpected next check %+v", *out.Next)
		}
		return
	}
	if out.Next == nil {
		t.Fatalf("no next check, want %s", tc.next)
	}
	n := out.Next
	if n.Check != tc.next || n.Target.Container != tc.on || !slices.Equal(n.Support, tc.by) {
		t.Errorf("next = %s on %q by %v, want %s on %q by %v",
			n.Check, n.Target.Container, n.Support, tc.next, tc.on, tc.by)
	}
}

// The worked example: both failures, their proximity and run binding.
func TestAssessReportsProximityWithoutCause(t *testing.T) {
	in := baseInput(probe(), logRead(ReadLines), token(ExpiryNone))
	out, err := Assess(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	near, ok := find(out, CodeFailuresProximate)
	if !ok || near.Interval != 5*time.Second || near.EvidenceAt != at(40) ||
		near.CollectedAt != at(50) {
		t.Fatalf("proximity = %+v", near)
	}
	probeObs, _ := find(out, CodeProbeFailed)
	tokenObs, _ := find(out, CodeTokenRejected)
	if probeObs.Status != 503 || tokenObs.Status != 401 || probeObs.EvidenceAt != at(40) ||
		probeObs.CollectedAt != at(41) || tokenObs.EvidenceAt != at(35) {
		t.Errorf("probe %+v token %+v", probeObs, tokenObs)
	}
	want := Target{Cluster: "cluster-a", Namespace: "shop", Workload: "wl-7f3a",
		Episode: episode(), PodUID: "uid-1", Container: "app", Run: Run{
			ContainerID: "cid-app-1", StartedAt: t0, Restarts: 0, RestartsKnown: true}}
	for _, target := range []Target{out.Target, near.Target, out.Next.Target} {
		if target != want {
			t.Errorf("target = %+v, want %+v", target, want)
		}
	}
	if out.AssessedAt != in.Now {
		t.Errorf("assessed at %v", out.AssessedAt)
	}
}

func TestAssessAmbiguousProbeIsUnattributed(t *testing.T) {
	in := input(func(in *Input) { ambiguousPod(in); in.Selected = "app" },
		with(probe(), noFieldPath))
	out, err := Assess(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := find(out, CodeProbeFailed)
	if o.Target.Container != "" || o.Target.Run != (Run{}) || out.Target.Container != "" {
		t.Errorf("probe attributed: observation %+v, target %+v", o.Target, out.Target)
	}
	if out.Next.Target.Run.ContainerID != "cid-app-1" {
		t.Errorf("read target %+v", out.Next.Target)
	}
}
