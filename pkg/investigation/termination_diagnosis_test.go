package investigation

import (
	"strings"
	"testing"
)

// A repeated non-zero exit is a termination mechanism plus Kubernetes'
// backoff; the application cause stays unknown and no unrelated advice
// appears.
func TestDiagnoseTerminationRepeatedErrorExit(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			c := f.newCase(f.policy("Always"), f.spec("app", "python:3.12", ResourceDetail{}),
				f.ended("app", RecencyPrevious, "Error", 1, -100, -90), f.waiting("app", "CrashLoopBackOff", 4712))
			for name, rule := range map[string]diagnose{"family": DiagnoseTermination, "all": DiagnoseKubernetes} {
				r := mustMatch(t, rule, c)
				if got := findingCodes(r); len(got) != 2 || got[0] != FindingExitNonZero || got[1] != FindingRestartBackoff {
					t.Fatalf("%s findings %v", name, got)
				}
				exit := r.Findings[0]
				if !strings.Contains(exit.Summary, "Error, exit code 1") || !strings.Contains(exit.Summary, "4,712") ||
					!hasLimitCode(exit, GapCauseUnverified) || r.Outcome != OutcomePartial {
					t.Errorf("%s exit finding %+v outcome %s", name, exit, r.Outcome)
				}
				if s := r.Findings[1].Summary; !strings.Contains(s, "CrashLoopBackOff after 4,712 restarts") ||
					!strings.Contains(s, "not their cause") {
					t.Errorf("backoff %q", s)
				}
				logs := recommendationFor(t, r, ActionInspectRunLogs)
				if logs.Command != (Command{Verb: VerbLogs, Kind: "pod", Name: logs.Target.PodName, Namespace: logs.Target.Namespace,
					Container: "app", Previous: true}) || !strings.Contains(logs.Summary, "does not establish") {
					t.Errorf("next check %q", logs.Summary)
				}
				recommendationFor(t, r, ActionConfirmStableRun)
				text := strings.ToLower(resultText(r))
				for _, bad := range []string{"probe", "memory", "secret", "configmap", "deterministic", "oom"} {
					if strings.Contains(text, bad) {
						t.Errorf("%s result mentions %q:\n%s", name, bad, text)
					}
				}
				assertNoUnsupported(t, r, ActionReviewMemoryUsage, ActionVerifyProbeEndpoint, ActionVerifyConfigReference)
			}
		})
	}
}

func TestDiagnoseTerminationEndings(t *testing.T) {
	f := pods()[0]
	for _, tc := range []struct {
		name    string
		extra   []Observation
		reason  string
		exit    int
		signal  int
		finding FindingCode
		action  ActionCode
		text    string
	}{
		{"success without probes", []Observation{f.policy("Always")}, "Completed", 0, 0,
			FindingExitsSuccessfully, ActionCheckProcessLifecycle, "restartPolicy Always starts the container again"},
		{"success with liveness", []Observation{f.httpProbe("app", ProbeLiveness, "/live", "8080", 3)}, "Completed", 0, 0,
			FindingExitsSuccessfully, ActionCheckRestartTrigger, "ended with Completed, exit code 0"},
		{"conventional signal", nil, "Error", 143, 0, FindingSignalTermination, ActionInspectRunLogs, "signal 15"},
		{"reported signal", nil, "Error", 2, 9, FindingSignalTermination, ActionInspectRunLogs, "reports signal 9"},
		{"start error", nil, "StartError", 128, 0, FindingStartFailed, ActionInspectStartError, "could not start"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			end := f.ended("app", RecencyPrevious, tc.reason, tc.exit, -100, -90)
			end.Detail.Signal = tc.signal
			obs := append(tc.extra, end, f.waiting("app", "CrashLoopBackOff", 3))
			r := mustMatch(t, DiagnoseTermination, f.newCase(obs...))
			got := finding(t, r, tc.finding)
			if !strings.Contains(got.Summary, tc.text) {
				t.Errorf("summary %q lacks %q", got.Summary, tc.text)
			}
			recommendationFor(t, r, tc.action)
			assertNoUnsupported(t, r)
		})
	}
}

// An exit code stands for a signal only when that signal exists; 137 alone
// is never an OOM kill, and an explicit OOMKilled always is.
func TestExitCodeSignals(t *testing.T) {
	f := pods()[0]
	for _, tc := range []struct {
		exit, signal int
		reason       string
		want         FindingCode
		text         string
	}{
		{1, 0, "Error", FindingExitNonZero, "exit code 1"}, {127, 0, "Error", FindingExitNonZero, "exit code 127"},
		{128, 0, "Error", FindingExitNonZero, "exit code 128"}, {129, 0, "Error", FindingSignalTermination, "on signal 1,"},
		{139, 0, "Error", FindingSignalTermination, "on signal 11,"}, {143, 0, "Error", FindingSignalTermination, "on signal 15,"},
		{192, 0, "Error", FindingSignalTermination, "on signal 64,"}, {193, 0, "Error", FindingExitNonZero, "exit code 193"},
		{254, 0, "Error", FindingExitNonZero, "exit code 254"}, {255, 0, "Error", FindingExitNonZero, "exit code 255"},
		{255, 9, "Error", FindingSignalTermination, "reports signal 9"}, {1, 127, "Error", FindingExitNonZero, "exit code 1"},
		{137, 0, "Error", FindingSigkill, "memory exhaustion is not established"},
		{137, 0, "OOMKilled", FindingOOMKilled, "OOMKilled"}, {1, 0, "OOMKilled", FindingOOMKilled, "OOMKilled"},
	} {
		t.Run(itoa(tc.exit)+"/"+itoa(tc.signal)+"/"+tc.reason, func(t *testing.T) {
			end := f.ended("app", RecencyPrevious, tc.reason, tc.exit, -100, -90)
			end.Detail.Signal = tc.signal
			r := mustMatch(t, DiagnoseKubernetes, f.newCase(end, f.waiting("app", "CrashLoopBackOff", 3)))
			got := finding(t, r, tc.want)
			if !strings.Contains(got.Summary, tc.text) {
				t.Errorf("summary %q lacks %q", got.Summary, tc.text)
			}
			if tc.want == FindingExitNonZero && strings.Contains(resultText(r), "on signal") {
				t.Errorf("a signal was inferred: %s", resultText(r))
			}
		})
	}
}

func TestDiagnoseTerminationWithoutDetails(t *testing.T) {
	f := pods()[1]
	t.Run("backoff without termination", func(t *testing.T) {
		r := mustMatch(t, DiagnoseTermination, f.newCase(f.waiting("app", "CrashLoopBackOff", 5)))
		b := finding(t, r, FindingRestartBackoff)
		if !hasLimitCode(b, GapTerminationUnknown) || !strings.Contains(b.Summary, "does not report how the last run ended") {
			t.Errorf("backoff %+v", b)
		}
	})
	t.Run("restarts without termination", func(t *testing.T) {
		r := mustMatch(t, DiagnoseTermination, f.newCase(f.running("app", true, 0, 2)))
		if r.Outcome != OutcomeInsufficient || len(r.Findings) != 0 || !hasLimit(r.Gaps, GapTerminationUnknown) {
			t.Errorf("outcome %s findings %v gaps %v", r.Outcome, findingCodes(r), r.Gaps)
		}
	})
	t.Run("unknown exit code", func(t *testing.T) {
		end := f.ended("app", RecencyPrevious, "Error", 0, -100, -90)
		end.Detail.ExitCodeKnown = false
		r := mustMatch(t, DiagnoseTermination, f.newCase(end, f.waiting("app", "CrashLoopBackOff", 2)))
		if got := finding(t, r, FindingTerminatedUnknown); !strings.Contains(got.Summary, "exit code not reported") {
			t.Errorf("summary %q", got.Summary)
		}
	})
	t.Run("run start error", func(t *testing.T) {
		r := mustMatch(t, DiagnoseTermination, f.newCase(f.waiting("app", "RunContainerError", 1)))
		finding(t, r, FindingStartFailed)
		recommendationFor(t, r, ActionInspectStartError)
	})
}

// An init container's failure is worded as initialization and its logs are
// the next check; a recovered container's earlier exit is history.
func TestDiagnoseTerminationRoles(t *testing.T) {
	f := pods()[0]
	t.Run("init container", func(t *testing.T) {
		r := mustMatch(t, DiagnoseTermination, f.newCase(f.role("fetch-token"),
			f.ended("fetch-token", RecencyPrevious, "Error", 1, -50, -45), f.waiting("fetch-token", "CrashLoopBackOff", 9)))
		exit := finding(t, r, FindingExitNonZero)
		if !strings.HasPrefix(exit.Summary, "Init container fetch-token's previous run") {
			t.Errorf("summary %q", exit.Summary)
		}
		if logs := recommendationFor(t, r, ActionInspectRunLogs); logs.Command.Container != "fetch-token" || !logs.Command.Previous {
			t.Errorf("logs %+v", logs)
		}
		if v := recommendationFor(t, r, ActionConfirmStableRun); !strings.Contains(v.Summary, "exits 0") {
			t.Errorf("verification %q", v.Summary)
		}
	})
	t.Run("recovered container", func(t *testing.T) {
		r := mustMatch(t, DiagnoseTermination, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
			f.running("app", true, -80, 1)))
		exit := finding(t, r, FindingExitNonZero)
		if !hasLimitCode(exit, GapRecovered) || hasAction(r, ActionVerification) {
			t.Errorf("finding %+v actions %v", exit, actionCodes(r))
		}
	})
}

// The family does not activate on evidence that is not a failed run, and
// leaves memory, image and configuration waits to their families.
func TestDiagnoseTerminationNegative(t *testing.T) {
	f := pods()[0]
	for name, c := range map[string]Case{
		"healthy":           f.newCase(f.running("app", true, 0, 0)),
		"completed once":    f.newCase(f.ended("app", RecencyCurrent, "Completed", 0, -100, -90)),
		"image pull":        f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90), f.waiting("app", "ImagePullBackOff", 1)),
		"config error":      f.newCase(f.waiting("app", "CreateContainerConfigError", 0)),
		"waiting init":      f.newCase(f.waiting("app", "PodInitializing", 0)),
		"spec only":         f.newCase(f.spec("app", "nginx", ResourceDetail{}), f.policy("Always")),
		"restart count one": f.newCase(f.running("app", true, 0, 0), f.httpProbe("app", ProbeLiveness, "/live", "80", 3)),
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseTermination, c) })
	}
	t.Run("oom left to memory", func(t *testing.T) {
		for _, end := range []Observation{f.ended("app", RecencyPrevious, "OOMKilled", 137, -100, -90),
			f.ended("app", RecencyPrevious, "Error", 137, -100, -90)} {
			r := mustMatch(t, DiagnoseTermination, f.newCase(end, f.waiting("app", "CrashLoopBackOff", 2)))
			if got := findingCodes(r); len(got) != 1 || got[0] != FindingRestartBackoff {
				t.Errorf("findings %v", got)
			}
		}
	})
}
