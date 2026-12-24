package investigation

import (
	"strings"
	"testing"
)

// OOMKilled reports the known memory configuration and never concludes that
// the limit is too low or proposes a value.
func TestDiagnoseMemoryOOMKilled(t *testing.T) {
	for _, f := range pods() {
		for _, tc := range []struct {
			name string
			spec []Observation
			text []string
		}{
			{"limit", []Observation{f.spec("app", "api:1", ResourceDetail{MemoryRequest: "128Mi", MemoryLimit: "256Mi"})},
				[]string{"memory limit is 256Mi and its request 128Mi", "against its memory limit of 256Mi before changing"}},
			{"no limit", []Observation{f.spec("app", "api:1", ResourceDetail{})},
				[]string{"sets no container memory limit", "does not show that a container limit was reached", "memory available on its node"}},
			{"spec unknown", nil, []string{"memory configuration was not observed"}},
		} {
			t.Run(f.name()+"/"+tc.name, func(t *testing.T) {
				obs := append(tc.spec, f.ended("app", RecencyPrevious, "OOMKilled", 137, -100, -90), f.waiting("app", "CrashLoopBackOff", 6))
				r := mustMatch(t, DiagnoseKubernetes, f.newCase(obs...))
				oom := finding(t, r, FindingOOMKilled)
				if !hasLimitCode(oom, GapUsageUnknown) || !hasLimitCode(oom, GapCauseUnverified) || r.Outcome != OutcomePartial {
					t.Errorf("finding %+v outcome %s", oom, r.Outcome)
				}
				text := resultText(r)
				for _, want := range tc.text {
					if !strings.Contains(text, want) {
						t.Errorf("result lacks %q:\n%s", want, text)
					}
				}
				for _, bad := range []string{"below actual usage", "too low", "512Mi", "1Gi"} {
					if strings.Contains(text, bad) {
						t.Errorf("result claims %q", bad)
					}
				}
				recommendationFor(t, r, ActionReviewMemoryUsage)
				recommendationFor(t, r, ActionConfirmNoOOM)
				if containsCode(findingCodes(r), FindingExitNonZero) || containsCode(findingCodes(r), FindingSignalTermination) {
					t.Errorf("termination duplicated the OOM finding: %v", findingCodes(r))
				}
				assertNoUnsupported(t, r)
			})
		}
	}
}

// Exit code 137 alone is SIGKILL, not memory exhaustion.
func TestDiagnoseMemorySigkill(t *testing.T) {
	f := pods()[0]
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.spec("app", "api:1", ResourceDetail{MemoryLimit: "1Gi"}),
		f.ended("app", RecencyPrevious, "Error", 137, -100, -90), f.waiting("app", "CrashLoopBackOff", 2)))
	kill := finding(t, r, FindingSigkill)
	if !strings.Contains(kill.Summary, "memory exhaustion is not established") || containsCode(findingCodes(r), FindingOOMKilled) {
		t.Errorf("findings %v sigkill %q", findingCodes(r), kill.Summary)
	}
	recommendationFor(t, r, ActionCheckKillSource)
	if containsAction(r, ActionReviewMemoryUsage) {
		t.Error("exit code 137 alone led to a memory review")
	}
	t.Run("probe kill", func(t *testing.T) {
		r := mustMatch(t, DiagnoseMemory, f.newCase(f.ended("app", RecencyPrevious, "Error", 137, -100, -90),
			f.waiting("app", "CrashLoopBackOff", 2), f.kill("app", ProbeLiveness, -95)))
		if got := finding(t, r, FindingSigkill); len(got.Limits) != 0 || containsAction(r, ActionCheckKillSource) {
			t.Errorf("finding %+v actions %v", got, actionCodes(r))
		}
	})
}

func TestDiagnoseMemoryNodeAndEviction(t *testing.T) {
	f := pods()[1]
	pressure := Observation{Code: CodeNodePressure, Source: SourceResource, Strength: StrengthObserved, Target: f.pod(),
		CollectedAt: at(45), Detail: Detail{Reason: "MemoryPressure"}}
	t.Run("pressure supports oom", func(t *testing.T) {
		r := mustMatch(t, DiagnoseMemory, f.newCase(f.ended("app", RecencyPrevious, "OOMKilled", 137, -100, -90),
			f.waiting("app", "CrashLoopBackOff", 2), pressure))
		if got := findingCodes(r); len(got) != 2 || got[0] != FindingOOMKilled || got[1] != FindingNodeMemoryPressure {
			t.Errorf("findings %v", got)
		}
	})
	t.Run("pressure alone", func(t *testing.T) {
		mustNotMatch(t, DiagnoseMemory, f.newCase(f.running("app", true, 0, 0), pressure))
	})
	for reason, gap := range map[string]GapCode{"memory": GapCauseUnverified, "": GapUnsupported} {
		t.Run("evicted "+reason, func(t *testing.T) {
			evicted := status(CodePodEvicted, f.pod()).withDetail(Detail{Reason: reason})
			r := mustMatch(t, DiagnoseMemory, f.newCase(evicted, pressure))
			if e := finding(t, r, FindingEvicted); !hasLimitCode(e, gap) {
				t.Errorf("eviction %+v", e)
			}
			recommendationFor(t, r, ActionCheckNodeMemory)
			recommendationFor(t, r, ActionConfirmNoEviction)
		})
	}
	t.Run("ordinary exit", func(t *testing.T) {
		mustNotMatch(t, DiagnoseMemory, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
			f.waiting("app", "CrashLoopBackOff", 2), f.spec("app", "api:1", ResourceDetail{MemoryLimit: "64Mi"})))
	})
}
