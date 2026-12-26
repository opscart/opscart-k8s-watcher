package investigation

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// checkoutCase is a liveness probe requesting a path that returns 404 on a
// named port, with the previous run completing with exit 0.
func checkoutCase(f podFixture, failAt int, extra ...Observation) Case {
	obs := []Observation{f.policy("Always"),
		f.httpProbe("web", ProbeLiveness, "/this-path-does-not-exist", "http", 1),
		f.ended("web", RecencyPrevious, "Completed", 0, -100, -80),
		f.waiting("web", "CrashLoopBackOff", 12),
		f.probeFailed("web", ProbeLiveness, 404, 40, failAt)}
	return f.newCase(append(obs, extra...)...)
}

// withThreshold sets the failure threshold of every probe in c.
func withThreshold(c Case, n int) Case {
	for i := range c.Evidence {
		if c.Evidence[i].Code == CodeProbeConfigured {
			c.Evidence[i].Detail.Probe.Threshold = n
		}
	}
	return c
}

func TestDiagnoseProbeLivenessEndpoint(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name()+"/attributed", func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, checkoutCase(f, -85, f.kill("web", ProbeLiveness, -84)))
			live := finding(t, r, FindingLivenessFailing)
			if !strings.Contains(live.Summary, "HTTP GET /this-path-does-not-exist on port http") ||
				!strings.Contains(live.Summary, "failure threshold 1") || !strings.Contains(live.Summary, "returned HTTP 404") ||
				!hasLimitCode(live, GapConfigUnknown) || hasLimitCode(live, GapCauseUnverified) {
				t.Errorf("liveness finding %+v", live)
			}
			attributed := finding(t, r, FindingProbeRestart)
			if attributed.Basis != BasisInferred || len(attributed.Support) != 3 {
				t.Errorf("attribution %+v", attributed)
			}
			if r.Outcome != OutcomeSupported {
				t.Errorf("outcome %s gaps %v", r.Outcome, r.Gaps)
			}
			verify := recommendationFor(t, r, ActionVerifyProbeEndpoint)
			if !strings.Contains(verify.Summary, "rather than a guessed path") || !strings.Contains(verify.Summary, "and receives HTTP 404") ||
				strings.HasPrefix(verify.Summary, "If ") || len(verify.Limits) != 0 {
				t.Errorf("endpoint check %+v", verify)
			}
			if strings.Count(resultText(r), "/") != strings.Count(resultText(r), "/this-path-does-not-exist") {
				t.Errorf("a path other than the configured one appears:\n%s", resultText(r))
			}
			for _, a := range r.Recommendations {
				if a.Code == ActionCheckRestartTrigger || a.Kind == ActionRemediation {
					t.Errorf("unexpected %s", a.Code)
				}
			}
			assertNoUnsupported(t, r)
		})
		t.Run(f.name()+"/unattributed", func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, withThreshold(checkoutCase(f, -85), 3))
			live := finding(t, r, FindingLivenessFailing)
			if !hasLimitCode(live, GapCauseUnverified) || !strings.Contains(live.Summary, "not established that the probe caused") {
				t.Errorf("liveness finding %+v", live)
			}
			if r.Outcome != OutcomePartial || containsCode(findingCodes(r), FindingProbeRestart) {
				t.Errorf("outcome %s findings %v", r.Outcome, findingCodes(r))
			}
			recommendationFor(t, r, ActionCheckRestartTrigger)
		})
		t.Run(f.name()+"/earlier event", func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, checkoutCase(f, -200, f.kill("web", ProbeLiveness, -199)))
			old := finding(t, r, FindingProbeEarlier)
			if !hasLimitCode(old, GapBeforeCandidate) || !strings.Contains(old.Summary, "not evidence about the latest restart") ||
				r.Findings[len(r.Findings)-1].Code != FindingProbeEarlier {
				t.Errorf("findings %v earlier %+v", findingCodes(r), old)
			}
			if containsCode(findingCodes(r), FindingProbeRestart) || containsCode(findingCodes(r), FindingLivenessFailing) ||
				r.Outcome != OutcomePartial {
				t.Errorf("earlier event explained the latest restart: %v %s", findingCodes(r), r.Outcome)
			}
			recommendationFor(t, r, ActionCheckProbeCurrent)
			// The configured path was rejected when that was observed; the
			// check is conditional and speaks of that response in the past.
			a := recommendationFor(t, r, ActionVerifyProbeEndpoint)
			if !slices.Contains(a.Findings, old.ID) || !limitsHave(a.Limits, GapBeforeCandidate) ||
				!strings.HasPrefix(a.Summary, "If the liveness probe of container web still fails, verify which health endpoint") ||
				!strings.Contains(a.Summary, "received HTTP 404 when the earlier failure was reported") ||
				strings.Contains(a.Summary, "receives") || strings.Contains(a.Summary, "returns") {
				t.Errorf("endpoint check %+v", a)
			}
		})
		t.Run(f.name()+"/earlier access denial", func(t *testing.T) {
			c := withThreshold(checkoutCase(f, -200), 3)
			for i, o := range c.Evidence {
				if o.Code == CodeLivenessFailed {
					c.Evidence[i].Status = 403
				}
			}
			r := mustMatch(t, DiagnoseKubernetes, c)
			a := recommendationFor(t, r, ActionCheckProbeAccess)
			if !strings.HasPrefix(a.Summary, "If the liveness probe of container web still fails, check whether") ||
				!strings.Contains(a.Summary, "received HTTP 403 when the earlier failure was reported") ||
				strings.Contains(a.Summary, "receives") || !limitsHave(a.Limits, GapBeforeCandidate) {
				t.Errorf("access check %+v", a)
			}
		})
	}
}

// A readiness failure establishes unreadiness and never a restart or a
// credential failure.
func TestDiagnoseProbeReadiness(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.httpProbe("app", ProbeReadiness, "/ready-check", "8080", 3),
				f.running("app", false, -300, 0), f.probeFailed("app", ProbeReadiness, 503, 90, 40)))
			ready := finding(t, r, FindingReadinessFailing)
			if !strings.Contains(ready.Summary, "running but unready") || !strings.Contains(ready.Summary, "normally prevents") ||
				!strings.Contains(ready.Summary, "does not trigger a container restart") || strings.Contains(ready.Summary, "endpoints") ||
				!hasLimitCode(ready, GapCauseUnverified) || len(r.Findings) != 1 {
				t.Errorf("findings %v readiness %+v", findingCodes(r), ready)
			}
			if a := recommendationFor(t, r, ActionCheckProbeHealth); !strings.Contains(a.Summary, "initialization") {
				t.Errorf("check %q", a.Summary)
			}
			text := strings.ToLower(resultText(r))
			for _, bad := range []string{"credential", "token", "restarted", "expired", "caused"} {
				if strings.Contains(text, bad) {
					t.Errorf("readiness result mentions %q", bad)
				}
			}
		})
	}
	f := pods()[0]
	t.Run("recovered", func(t *testing.T) {
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.running("app", true, -300, 0), f.probeFailed("app", ProbeReadiness, 503, 2, 40)))
		if old := finding(t, r, FindingProbeEarlier); !hasLimitCode(old, GapRecovered) {
			t.Errorf("finding %+v", old)
		}
	})
	t.Run("earlier run", func(t *testing.T) {
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -500, -400),
			f.running("app", false, -300, 1), f.probeFailed("app", ProbeReadiness, 503, 2, -450)))
		if old := finding(t, r, FindingProbeEarlier); !strings.Contains(old.Summary, timeText(at(-300))) {
			t.Errorf("finding %q", old.Summary)
		}
	})
}

// Each observed failure output selects its own check; none proposes an
// endpoint or a threshold change.
func TestDiagnoseProbeOutputs(t *testing.T) {
	f := pods()[1]
	for _, tc := range []struct {
		name   string
		fail   Observation
		action ActionCode
		gap    GapCode
		text   string
	}{
		{"401", f.probeFailed("app", ProbeLiveness, 401, 3, 40), ActionCheckProbeAccess, GapConfigUnknown, "requires authentication"},
		{"403", f.probeFailed("app", ProbeLiveness, 403, 3, 40), ActionCheckProbeAccess, GapConfigUnknown, "HTTP 403"},
		{"405", f.probeFailed("app", ProbeLiveness, 405, 3, 40), ActionVerifyProbeEndpoint, GapConfigUnknown, "HTTP 405"},
		{"500", f.probeFailed("app", ProbeLiveness, 500, 3, 40), ActionCheckProbeHealth, GapCauseUnverified, "dependencies"},
		{"refused", f.probeOutput("app", ProbeLiveness, ProbeRefused, 40), ActionCheckProbeListener, GapCauseUnverified, "initial delay 0s"},
		{"timeout", f.probeOutput("app", ProbeLiveness, ProbeTimeout, 40), ActionCheckProbeLatency, GapCauseUnverified, "timeout of 1s"},
		{"other", f.probeOutput("app", ProbeLiveness, ProbeOther, 40), ActionInspectProbeOutput, GapUnsupported, "not classified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := mustMatch(t, DiagnoseProbe, f.newCase(f.httpProbe("app", ProbeLiveness, "/live", "8080", 3),
				f.running("app", false, 0, 0), tc.fail))
			live := finding(t, r, FindingLivenessFailing)
			if !hasLimitCode(live, tc.gap) || !strings.Contains(live.Summary, "current run") {
				t.Errorf("finding %+v", live)
			}
			if a := recommendationFor(t, r, tc.action); !strings.Contains(a.Summary, tc.text) {
				t.Errorf("check %q lacks %q", a.Summary, tc.text)
			}
			assertNoUnsupported(t, r)
		})
	}
}

func TestDiagnoseProbeEvidenceLimits(t *testing.T) {
	f := pods()[0]
	t.Run("configuration not observed", func(t *testing.T) {
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.running("app", false, 0, 0), f.probeFailed("app", ProbeLiveness, 404, 2, 40)))
		if live := finding(t, r, FindingLivenessFailing); !strings.Contains(live.Summary, "configuration not observed") {
			t.Errorf("summary %q", live.Summary)
		}
		recommendationFor(t, r, ActionCompareProbeConfig)
	})
	t.Run("missing timestamp", func(t *testing.T) {
		fail := f.probeFailed("app", ProbeLiveness, 404, 2, 40)
		fail.EvidenceAt = time.Time{}
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.running("app", false, 0, 0), fail))
		if old := finding(t, r, FindingProbeEarlier); !hasLimitCode(old, GapUnknownTime) {
			t.Errorf("finding %+v", old)
		}
	})
	t.Run("multi-container attribution", func(t *testing.T) {
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.running("app", true, 0, 0), f.running("proxy", false, 0, 0),
			f.probeFailed("proxy", ProbeReadiness, 503, 2, 40)))
		if got := finding(t, r, FindingReadinessFailing); got.Target.Container != "proxy" {
			t.Errorf("target %+v", got.Target)
		}
	})
	t.Run("pod-scoped event", func(t *testing.T) {
		fail := f.probeFailed("", ProbeReadiness, 503, 2, 40)
		fail.Target = f.pod()
		mustNotMatch(t, DiagnoseProbe, f.newCase(f.running("app", false, 0, 0), f.running("proxy", false, 0, 0), fail))
	})
	t.Run("oom conflicts with probe kill", func(t *testing.T) {
		r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.httpProbe("app", ProbeLiveness, "/live", "8080", 3),
			f.ended("app", RecencyPrevious, "OOMKilled", 137, -100, -80), f.waiting("app", "CrashLoopBackOff", 4),
			f.probeFailed("app", ProbeLiveness, 500, 3, -85), f.kill("app", ProbeLiveness, -84)))
		if got := finding(t, r, FindingProbeRestart); !hasLimitCode(got, GapConflict) || r.Outcome != OutcomePartial {
			t.Errorf("attribution %+v outcome %s", got, r.Outcome)
		}
	})
	t.Run("startup restart", func(t *testing.T) {
		start := f.httpProbe("app", ProbeStartup, "/started", "8080", 30)
		r := mustMatch(t, DiagnoseProbe, f.newCase(start, f.ended("app", RecencyPrevious, "Error", 143, -400, -80),
			f.waiting("app", "CrashLoopBackOff", 2), f.probeOutput("app", ProbeStartup, ProbeRefused, -90),
			f.kill("app", ProbeStartup, -85)))
		finding(t, r, FindingStartupFailing)
		finding(t, r, FindingProbeRestart)
	})
	t.Run("liveness kill does not attribute startup", func(t *testing.T) {
		r := mustMatch(t, DiagnoseProbe, f.newCase(f.ended("app", RecencyPrevious, "Error", 143, -400, -80),
			f.waiting("app", "CrashLoopBackOff", 2), f.probeOutput("app", ProbeStartup, ProbeRefused, -90),
			f.kill("app", ProbeLiveness, -85)))
		if containsCode(findingCodes(r), FindingProbeRestart) {
			t.Errorf("findings %v", findingCodes(r))
		}
	})
}

func TestDiagnoseProbeNegative(t *testing.T) {
	f := pods()[0]
	for name, c := range map[string]Case{
		"configured only": f.newCase(f.httpProbe("app", ProbeLiveness, "/live", "8080", 3), f.running("app", true, 0, 0)),
		"kill only": f.newCase(f.ended("app", RecencyPrevious, "Completed", 0, -100, -80), f.waiting("app", "CrashLoopBackOff", 2),
			f.kill("app", ProbeLiveness, -84)),
		"crash without probes": f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -80), f.waiting("app", "CrashLoopBackOff", 2)),
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseProbe, c) })
	}
}

func containsCode(codes []FindingCode, code FindingCode) bool {
	for _, c := range codes {
		if c == code {
			return true
		}
	}
	return false
}

func containsAction(r Result, code ActionCode) bool {
	for _, a := range r.Recommendations {
		if a.Code == code {
			return true
		}
	}
	return false
}

func limitsHave(gaps []Gap, code GapCode) bool {
	return slices.ContainsFunc(gaps, func(g Gap) bool { return g.Code == code })
}
