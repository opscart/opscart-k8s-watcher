package investigation

import (
	"strings"
	"testing"
)

// A configuration object or key is reported missing only when Kubernetes
// named it; the guidance never reads or reveals its contents.
func TestDiagnoseConfigurationMissing(t *testing.T) {
	for _, f := range pods() {
		for _, tc := range []struct {
			name, kind, object, key, text string
		}{
			{"secret", "Secret", "app-credentials", "", "it reports Secret app-credentials not found in namespace " + f.s.namespace},
			{"configmap", "ConfigMap", "app-settings", "", "ConfigMap app-settings not found"},
			{"key", "ConfigMap", "app-settings", "LOG_LEVEL", "key LOG_LEVEL not found in ConfigMap app-settings"},
		} {
			t.Run(f.name()+"/"+tc.name, func(t *testing.T) {
				r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.waiting("app", "CreateContainerConfigError", 0),
					f.missing("app", tc.kind, tc.object, tc.key)))
				m := finding(t, r, FindingConfigMissing)
				if !strings.Contains(m.Summary, tc.text) || r.Outcome != OutcomeSupported || len(r.Findings) != 1 {
					t.Errorf("findings %v outcome %s summary %q", findingCodes(r), r.Outcome, m.Summary)
				}
				if a := recommendationFor(t, r, ActionVerifyConfigReference); !strings.Contains(a.Summary, "do not read or copy its values") {
					t.Errorf("check %q", a.Summary)
				}
				recommendationFor(t, r, ActionRestoreConfigReference)
				recommendationFor(t, r, ActionConfirmCreated)
				assertNoUnsupported(t, r)
			})
		}
	}
}

func TestDiagnoseConfigurationErrors(t *testing.T) {
	f := pods()[0]
	t.Run("unclassified config error", func(t *testing.T) {
		r := mustMatch(t, DiagnoseConfiguration, f.newCase(f.waiting("app", "CreateContainerConfigError", 0)))
		if e := finding(t, r, FindingConfigError); !hasLimitCode(e, GapUnsupported) || r.Outcome != OutcomePartial {
			t.Errorf("finding %+v", e)
		}
		recommendationFor(t, r, ActionInspectConfigError)
		if containsAction(r, ActionRestoreConfigReference) {
			t.Error("an unnamed error led to a configuration change")
		}
	})
	t.Run("create error", func(t *testing.T) {
		r := mustMatch(t, DiagnoseConfiguration, f.newCase(f.waiting("app", "CreateContainerError", 2)))
		finding(t, r, FindingCreateError)
		recommendationFor(t, r, ActionInspectStartError)
	})
}

// An application container waiting for a failed init container is not
// blamed: the next check selects the init container's previous run.
func TestDiagnoseConfigurationInitFailure(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.role("fetch-token"), f.policy("Always"),
				f.ended("fetch-token", RecencyPrevious, "Error", 1, -60, -55), f.waiting("fetch-token", "CrashLoopBackOff", 30),
				f.waiting("app", "PodInitializing", 0)))
			if got := findingCodes(r); len(got) != 3 || got[0] != FindingExitNonZero || got[1] != FindingWaitingOnInit ||
				got[2] != FindingRestartBackoff {
				t.Fatalf("findings %v", got)
			}
			if w := r.Findings[1]; !strings.Contains(w.Summary, "investigate fetch-token, not app") {
				t.Errorf("waiting finding %q", w.Summary)
			}
			logs := recommendationFor(t, r, ActionInspectRunLogs)
			if logs.Target.Container != "fetch-token" || logs.Command.Container != "fetch-token" || !logs.Command.Previous {
				t.Errorf("next check %+v", logs)
			}
			for _, a := range r.Recommendations {
				if a.Target.Container == "app" {
					t.Errorf("recommendation blames the application container: %s", a.Summary)
				}
			}
		})
	}
	f := pods()[0]
	t.Run("init still running", func(t *testing.T) {
		mustNotMatch(t, DiagnoseConfiguration, f.newCase(f.role("fetch-token"), f.running("fetch-token", false, 0, 0),
			f.waiting("app", "PodInitializing", 0)))
	})
	t.Run("init creating", func(t *testing.T) {
		mustNotMatch(t, DiagnoseConfiguration, f.newCase(f.role("fetch-token"), f.waiting("fetch-token", "ContainerCreating", 0),
			f.waiting("app", "PodInitializing", 0)))
	})
}

// A configuration reference or exit code never implies missing configuration.
func TestDiagnoseConfigurationNegative(t *testing.T) {
	f := pods()[1]
	mustNotMatch(t, DiagnoseConfiguration, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
		f.waiting("app", "CrashLoopBackOff", 4), f.pullSecret("regcred")))
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
		f.waiting("app", "CrashLoopBackOff", 4), f.missing("other", "Secret", "unrelated", "")))
	if containsCode(findingCodes(r), FindingConfigMissing) {
		t.Errorf("a missing reference of another container explained app: %v", findingCodes(r))
	}
}
