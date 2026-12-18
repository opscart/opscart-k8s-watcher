package investigation

import (
	"testing"
	"time"
)

func denial(edit func(*Evidence)) Evidence {
	ev := logRead(ReadDenied)
	ev.ID, ev.ContainerID, ev.At = "ev-denied", "", time.Time{}
	if edit != nil {
		edit(&ev)
	}
	return ev
}

func appRun(run Run) func(*Input) {
	return func(in *Input) { in.Pod.Containers[0].Run = run }
}

// Each gate on proposing a current log read has a negative case and a positive
// control that proposes the read.
func TestAssessCurrentLogGates(t *testing.T) {
	read := func(name string, in Input, codes []Code, gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: gaps,
			next: CheckCurrentLog, on: "app", by: readBy, stop: StopProposed}
	}
	noRead := func(name string, in Input, codes []Code, gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: gaps,
			next: CheckReadinessDep, on: "app", by: []string{"ev-probe"}, stop: StopProposed}
	}
	stopped := func(stop StopReason, name string, in Input, codes []Code,
		gaps ...GapCode) scenario {
		return scenario{name: name, in: in, codes: codes, gaps: gaps, stop: stop}
	}
	unattributed := func(in *Input) { in.Evidence[0].Container = "" }
	selectApp := func(in *Input) { ambiguousPod(in); unattributed(in); in.Selected = "app" }
	candidate := []Code{CodeProbeFailed, CodeRunningUnready}
	for _, tc := range []scenario{
		read("control: running container with known run", input(nil, probe()), podState),
		stopped(StopNotRunning, "container not running",
			input(func(in *Input) { in.Pod.Containers[0].Running = false }, probe()),
			[]Code{CodeProbeFailed}, GapNotRunning),
		read("control: selected container with known run",
			input(selectApp, probe()), candidate, GapUnattributed),
		stopped(StopAmbiguous, "selected container without known run",
			input(func(in *Input) { selectApp(in); appRun(Run{})(in) }, probe()),
			candidate, GapUnattributed, GapUnknownRun),
		read("control: selected run known by start only",
			input(func(in *Input) { selectApp(in); appRun(Run{StartedAt: t0})(in) }, probe()),
			candidate, GapUnattributed),
		stopped(StopAmbiguous, "candidate not running",
			input(func(in *Input) {
				unattributed(in)
				in.Pod.Containers[0].Running = false
			}, probe()),
			[]Code{CodeProbeFailed}, GapUnattributed, GapNotRunning),
		stopped(StopAmbiguous, "candidate without known run",
			input(func(in *Input) { unattributed(in); appRun(Run{})(in) }, probe()),
			candidate, GapUnattributed, GapUnknownRun),
		stopped(StopAmbiguous, "candidate with logs disabled",
			input(func(in *Input) { unattributed(in); in.Access.LogsDisabled = true }, probe()),
			candidate, GapUnattributed, GapLogsDisabled),
		stopped(StopAmbiguous, "candidate with denied read",
			input(unattributed, probe(), denial(nil)),
			candidate, GapUnattributed, GapLogDenied),
		noRead("denial without line time or run ID is honored",
			input(nil, probe(), denial(nil)), podState, GapLogDenied),
		noRead("denial for an earlier run of the same container is honored",
			input(nil, probe(), denial(func(e *Evidence) { e.ContainerID = "cid-app-0" })),
			podState, GapLogDenied),
		read("control: denial for a replaced pod",
			input(nil, probe(), denial(func(e *Evidence) { e.PodUID = "uid-0" })),
			podState, GapReplacedPod),
		read("control: denial in another namespace",
			input(nil, probe(), denial(func(e *Evidence) { e.Namespace = "other" })),
			podState, GapOtherTarget),
		read("control: denial without cluster",
			input(nil, probe(), denial(func(e *Evidence) { e.Cluster = "" })),
			podState, GapUnknownCluster),
		read("control: denial without pod UID",
			input(nil, probe(), denial(func(e *Evidence) { e.PodUID = "" })),
			podState, GapUnknownPod),
		read("control: denial from a prior episode",
			input(nil, probe(), denial(func(e *Evidence) {
				e.Episode = Episode{FirstSeen: at(-3600)}
			})),
			podState, GapPriorEpisode),
		read("control: denial for the sidecar",
			input(nil, probe(), denial(func(e *Evidence) { e.Container = "proxy" })),
			podState, GapOtherContainer),
		{name: "timeout after an empty read does not request it again",
			in: input(nil, probe(), with(logRead(ReadEmpty), func(e *Evidence) {
				e.ID, e.At, e.CollectedAt = "ev-log-0", at(45), at(45)
			}), logRead(ReadTimeout)),
			codes: plus(podState, CodeLogEmpty), gaps: []GapCode{GapLogTimeout},
			next: CheckReadinessDep, on: "app", by: []string{"ev-log-0", "ev-probe"},
			stop: StopProposed},
		noRead("read bound by attempt time counts as inspected",
			input(nil, probe(), with(logRead(ReadLines), func(e *Evidence) {
				e.ContainerID, e.At = "", time.Time{}
			})), podState),
		read("control: read without run ID or time",
			input(nil, probe(), with(logRead(ReadLines), func(e *Evidence) {
				e.ContainerID, e.At, e.CollectedAt = "", time.Time{}, time.Time{}
			})), podState, GapUnknownRun),
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, tc) })
	}
}

// Future execution must tell a denial (no permission) from an empty log (no
// data) and a timeout (no answer).
func TestAssessDistinguishesReadOutcomes(t *testing.T) {
	for _, tc := range []struct {
		outcome ReadOutcome
		code    Code
		gap     GapCode
	}{
		{ReadDenied, "", GapLogDenied},
		{ReadEmpty, CodeLogEmpty, ""},
		{ReadTimeout, "", GapLogTimeout},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			in := baseInput(probe(), logRead(tc.outcome))
			out := assess(t, in)
			_, empty := find(out, CodeLogEmpty)
			if empty != (tc.code == CodeLogEmpty) {
				t.Errorf("empty observation = %v", empty)
			}
			for _, g := range []GapCode{GapLogDenied, GapLogTimeout, GapStale} {
				if hasGap(out, g) != (g == tc.gap) {
					t.Errorf("gap %s = %v", g, hasGap(out, g))
				}
			}
		})
	}
}
