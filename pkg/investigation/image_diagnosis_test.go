package investigation

import (
	"strings"
	"testing"
)

// Each classified registry answer selects its own check; only a missing
// image supports a corrected reference, and pull secrets are named only.
func TestDiagnoseImagePull(t *testing.T) {
	for _, f := range pods() {
		for _, tc := range []struct {
			reason  string
			secrets bool
			action  ActionCode
			outcome Outcome
			text    string
		}{
			{PullAuthRejected, true, ActionVerifyRegistryAccess, OutcomeSupported, "imagePullSecrets regcred exist"},
			{PullAuthRejected, false, ActionVerifyRegistryAccess, OutcomeSupported, "references no imagePullSecrets"},
			{PullDenied, false, ActionVerifyRegistryAccess, OutcomeSupported, "confirm that the repository exists"},
			{PullNotFound, false, ActionVerifyImageReference, OutcomeSupported, "repository, tag or digest"},
			{PullDNS, false, ActionVerifyRegistryDNS, OutcomePartial, "resolve registry registry.example.com"},
			{PullConnectivity, false, ActionVerifyRegistryNetwork, OutcomePartial, "reach registry"},
			{PullTLS, false, ActionVerifyRegistryTLS, OutcomePartial, "trusts the certificate"},
			{PullRateLimited, false, ActionCheckRegistryLimit, OutcomeSupported, "rate limits"},
			{PullOther, false, ActionInspectPullError, OutcomePartial, "identify the registry's error"},
		} {
			t.Run(f.name()+"/"+tc.reason, func(t *testing.T) {
				obs := []Observation{f.spec("app", "registry.example.com/team/api:1.4", ResourceDetail{}),
					f.waiting("app", "ImagePullBackOff", 0),
					f.pull("app", tc.reason, "registry.example.com/team/api:1.4", "registry.example.com", 40)}
				if tc.secrets {
					obs = append(obs, f.pullSecret("regcred"))
				}
				r := mustMatch(t, DiagnoseKubernetes, f.newCase(obs...))
				pull := finding(t, r, FindingImagePull)
				if !strings.Contains(pull.Summary, "delays further pull attempts") || r.Outcome != tc.outcome ||
					len(r.Findings) != 1 {
					t.Errorf("findings %v outcome %s pull %q", findingCodes(r), r.Outcome, pull.Summary)
				}
				if a := recommendationFor(t, r, tc.action); !strings.Contains(a.Summary, tc.text) {
					t.Errorf("check %q lacks %q", a.Summary, tc.text)
				}
				if containsAction(r, ActionCorrectImageReference) != (tc.reason == PullNotFound) {
					t.Errorf("remediation %v", actionCodes(r))
				}
				recommendationFor(t, r, ActionConfirmImagePulled)
				assertNoUnsupported(t, r)
			})
		}
	}
}

func TestDiagnoseImagePullEvidenceLimits(t *testing.T) {
	f := pods()[0]
	t.Run("no event", func(t *testing.T) {
		r := mustMatch(t, DiagnoseImagePull, f.newCase(f.waiting("app", "ErrImagePull", 0)))
		if pull := finding(t, r, FindingImagePull); !hasLimitCode(pull, GapEventsUnknown) || r.Outcome != OutcomePartial {
			t.Errorf("finding %+v", pull)
		}
		recommendationFor(t, r, ActionInspectPullError)
	})
	t.Run("events denied", func(t *testing.T) {
		r := mustMatch(t, DiagnoseImagePull, f.newCase(f.waiting("app", "ImagePullBackOff", 0), f.eventsFailed("access_denied")))
		if pull := finding(t, r, FindingImagePull); !hasLimitCode(pull, GapAccessDenied) {
			t.Errorf("finding %+v", pull)
		}
	})
	t.Run("invalid name", func(t *testing.T) {
		r := mustMatch(t, DiagnoseImagePull, f.newCase(f.spec("app", "Bad:Image", ResourceDetail{}), f.waiting("app", "InvalidImageName", 0)))
		finding(t, r, FindingImageInvalid)
		recommendationFor(t, r, ActionVerifyImageReference)
	})
	t.Run("other container's event", func(t *testing.T) {
		r := mustMatch(t, DiagnoseImagePull, f.newCase(f.waiting("app", "ImagePullBackOff", 0),
			f.running("proxy", true, 0, 0), f.pull("proxy", PullNotFound, "proxy:1", "docker.io", 40)))
		if pull := finding(t, r, FindingImagePull); !hasLimitCode(pull, GapEventsUnknown) {
			t.Errorf("another container's pull event explained app: %+v", pull)
		}
	})
	t.Run("stale event", func(t *testing.T) {
		mustNotMatch(t, DiagnoseImagePull, f.newCase(f.running("app", true, 0, 0),
			f.pull("app", PullAuthRejected, "api:1", "docker.io", -400)))
	})
}
