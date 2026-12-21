package investigation

import (
	"strings"
	"testing"
)

// T05: a not-found lookup of a referenced claim for an unscheduled pod
// becomes a supported finding and a manifest check, never a storage change.
func TestDiagnoseVolumeMissingClaim(t *testing.T) {
	for _, s := range subjects {
		for _, code := range []Code{CodeSchedulingFailed, CodePodUnscheduled} {
			t.Run(s.cluster+"/"+string(code), func(t *testing.T) {
				r := mustMatch(t, DiagnoseVolume, s.newCase(obsScheduling(code, s.scope()),
					obsClaim(CodeClaimNotFound, s.pod(), "app-data", "")))
				f := r.Findings[0]
				want := "Pod " + s.podName + " in namespace " + s.namespace +
					" is unscheduled, and its lookup of claim app-data returned not found."
				if f.Code != FindingClaimNotFound || f.Summary != want || f.Strength != StrengthObserved ||
					!hasLimit(f.Limits, GapConfigUnknown) || r.Outcome != OutcomeSupported {
					t.Errorf("finding %+v outcome %s", f, r.Outcome)
				}
				if len(f.Support) != 2 || f.Support[0] != "o1" || f.Support[1] != "o2" {
					t.Errorf("support %v", f.Support)
				}
				next := action(t, r, ActionNextCheck)
				if next.Code != ActionCompareClaimName || next.Support[0] != "o2" ||
					hasAction(r, ActionRemediation) {
					t.Errorf("recommendations %+v", r.Recommendations)
				}
				if want := (Command{Verb: VerbDescribe, Kind: "pvc", Name: "app-data", Namespace: s.namespace}); next.Command != want {
					t.Errorf("claim check command %+v", next.Command)
				}
				assertNoStorageChange(t, r)
			})
		}
	}
}

// T06, T07: a lookup that failed leaves existence unknown and names why.
func TestDiagnoseVolumeInaccessibleClaim(t *testing.T) {
	for cause, want := range map[string]struct {
		gap  GapCode
		text string
	}{
		"access_denied": {GapAccessDenied, "denied"},
		"timed_out":     {GapReadTimeout, "timed out"},
		"read_failed":   {GapReadFailed, "unavailable (read_failed)"},
	} {
		for _, s := range subjects {
			t.Run(cause+"/"+s.cluster, func(t *testing.T) {
				r := mustMatch(t, DiagnoseVolume, s.newCase(obsScheduling(CodeSchedulingFailed, s.scope()),
					obsClaim(CodeClaimLookupFailed, s.pod(), "scratch", cause)))
				f := r.Findings[0]
				if f.Code != FindingClaimUnknown || r.Outcome != OutcomePartial ||
					!strings.HasSuffix(f.Summary, "is unknown because its lookup was "+want.text+".") ||
					strings.Contains(f.Summary, "not found") {
					t.Errorf("finding %+v outcome %s", f, r.Outcome)
				}
				if len(f.Limits) != 1 || f.Limits[0].Code != want.gap || f.Limits[0].Support[0] != "o2" {
					t.Errorf("limits %+v", f.Limits)
				}
				if next := action(t, r, ActionNextCheck); next.Code != ActionVerifyClaimExists ||
					next.Command != (Command{Verb: VerbDescribe, Kind: "pvc", Name: "scratch", Namespace: s.namespace}) {
					t.Errorf("next check %s %+v", next.Code, next.Command)
				}
				assertNoStorageChange(t, r)
			})
		}
	}
}

// A later not-found lookup of the same claim establishes absence and is the
// lookup cited for it.
func TestDiagnoseVolumeAbsenceCitesNotFound(t *testing.T) {
	s := subjects[0]
	r := mustMatch(t, DiagnoseVolume, s.newCase(obsScheduling(CodeSchedulingFailed, s.scope()),
		obsClaim(CodeClaimLookupFailed, s.pod(), "data", "access_denied"),
		obsClaim(CodeClaimNotFound, s.pod(), "data", "")))
	f := r.Findings[0]
	if f.Code != FindingClaimNotFound || f.Support[1] != "o3" || action(t, r, ActionNextCheck).Support[0] != "o3" {
		t.Errorf("finding %+v", f)
	}
}

// T08: a claim that was read, or a pod not shown unscheduled, is no volume
// diagnosis.
func TestDiagnoseVolumeWithoutItsEvidence(t *testing.T) {
	s := subjects[1]
	sched := obsScheduling(CodeSchedulingFailed, s.scope())
	for name, c := range map[string]Case{
		"claim found": s.newCase(sched, obsClaim(CodeClaimNotFound, s.pod(), "data", ""),
			obsClaim(CodeClaimFound, s.pod(), "data", "")),
		"only found":    s.newCase(sched, obsClaim(CodeClaimFound, s.pod(), "data", "")),
		"no scheduling": s.newCase(obsClaim(CodeClaimNotFound, s.pod(), "data", "")),
		"no pod name":   s.newCase(sched, obsClaim(CodeClaimNotFound, s.scope(), "data", "")),
		"no claim name": s.newCase(sched, Observation{Code: CodeClaimNotFound, Source: SourceResource,
			Strength: StrengthObserved, Target: s.pod()}),
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseVolume, c) })
	}
}

func assertNoStorageChange(t *testing.T, r Result) {
	t.Helper()
	for _, a := range r.Recommendations {
		lower := strings.ToLower(a.Summary)
		for _, change := range []string{"create", "delete", "storage class", "storageclass", "rename", "switch"} {
			if strings.Contains(lower, change) {
				t.Errorf("recommendation %q suggests %q", a.Summary, change)
			}
		}
	}
}
