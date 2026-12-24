package investigation

import (
	"strings"
	"testing"
)

// T01: an explicit expiry report becomes a supported, reported finding that
// assumes nothing about the Secret, its owner or a restart.
func TestDiagnoseTokenReportedExpiry(t *testing.T) {
	for _, s := range subjects {
		t.Run(s.cluster, func(t *testing.T) {
			app := s.container("app", RecencyPrevious)
			r := mustMatch(t, DiagnoseToken, s.newCase(
				obsRequest(app, 401, tokenDetail("mock-identity", ExpiryReported))))
			f := r.Findings[0]
			if f.Code != FindingTokenExpiryReported || f.Strength != StrengthReported ||
				f.Basis != BasisDirect || !hasLimit(f.Limits, GapConfigUnknown) ||
				r.Outcome != OutcomeSupported {
				t.Errorf("finding %+v outcome %s", f, r.Outcome)
			}
			want := "Container app (previous run) failed acquire_token against mock-identity with HTTP 401," +
				" and the application reported that the client secret expired."
			if f.Summary != want {
				t.Errorf("summary %q", f.Summary)
			}
			next, verify := action(t, r, ActionNextCheck), action(t, r, ActionVerification)
			if next.Code != ActionConfirmCredentialExpiry || next.Findings[0] != f.ID ||
				verify.Code != ActionConfirmTokenAcquisition || hasAction(r, ActionRemediation) {
				t.Errorf("recommendations %+v", r.Recommendations)
			}
			shown := strings.ToLower(f.Summary + next.Summary + verify.Summary)
			for _, unsupported := range []string{"secret object", "kubernetes secret", "team", "owner", "restart"} {
				if strings.Contains(shown, unsupported) {
					t.Errorf("unsupported claim %q", unsupported)
				}
			}
		})
	}
}

// T02: a 401 alone leaves the rejection reason unknown and never implies
// expiry.
func TestDiagnoseTokenUnexplainedRejection(t *testing.T) {
	for _, expiry := range []Expiry{ExpiryNone} {
		for _, s := range subjects {
			t.Run(string(expiry)+s.cluster, func(t *testing.T) {
				r := mustMatch(t, DiagnoseToken, s.newCase(
					obsRequest(s.container("worker", RecencyCurrent), 401, tokenDetail("", expiry))))
				f := r.Findings[0]
				if f.Code != FindingTokenRejected || !hasLimit(f.Limits, GapCauseUnverified) ||
					r.Outcome != OutcomePartial || strings.Contains(f.Summary, "expire") {
					t.Errorf("finding %+v outcome %s", f, r.Outcome)
				}
				if !strings.Contains(f.Summary, "against its identity provider") ||
					!strings.Contains(f.Summary, "rejection reason is unknown") {
					t.Errorf("summary %q", f.Summary)
				}
				if next := action(t, r, ActionNextCheck); next.Code != ActionCode(CheckIdentityProvider) {
					t.Errorf("next check %s", next.Code)
				}
			})
		}
	}
}

// T02b: a simulated expiry is acknowledged as simulated, never claimed as an
// actual expiry, and leaves the rejection reason unknown.
func TestDiagnoseTokenSimulatedExpiry(t *testing.T) {
	for _, s := range subjects {
		t.Run(s.cluster, func(t *testing.T) {
			r := mustMatch(t, DiagnoseToken, s.newCase(
				obsRequest(s.container("worker", RecencyCurrent), 401, tokenDetail("", ExpirySimulated))))
			f := r.Findings[0]
			if f.Code != FindingTokenRejected || !hasLimit(f.Limits, GapCauseUnverified) || r.Outcome != OutcomePartial {
				t.Errorf("finding %+v outcome %s", f, r.Outcome)
			}
			for _, want := range []string{"simulated client secret expiry", "does not show that the actual credential expired",
				"rejection reason is unknown"} {
				if !strings.Contains(f.Summary, want) {
					t.Errorf("summary %q lacks %q", f.Summary, want)
				}
			}
			if strings.Contains(f.Summary, "reported that the client secret expired") {
				t.Errorf("summary claims an actual expiry: %q", f.Summary)
			}
			next := action(t, r, ActionNextCheck)
			if next.Code != ActionCode(CheckIdentityProvider) || !strings.Contains(next.Summary, "do not rotate") {
				t.Errorf("next check %+v", next)
			}
		})
	}
}

// T03: only token acquisition answered 401 by the application's report counts.
func TestDiagnoseTokenIgnoresOtherFailures(t *testing.T) {
	s := subjects[0]
	app := s.container("app", RecencyCurrent)
	for name, o := range map[string]Observation{
		"other operation 401": obsRequest(app, 401, Detail{Operation: "submit_order"}),
		"token 403":           obsRequest(app, 403, tokenDetail("idp", ExpiryReported)),
		"token 500":           obsRequest(app, 500, tokenDetail("idp", ExpiryNone)),
		"not the application": {Code: CodeRequestFailed, Source: SourceKubeletEvent,
			Strength: StrengthObserved, Target: app, Status: 401, Detail: tokenDetail("idp", ExpiryNone)},
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseToken, s.newCase(o)) })
	}
}

// T04: an init container's failure is attributed to it and verified by its
// exit, citing the pod specification that establishes its role.
func TestDiagnoseTokenInitContainer(t *testing.T) {
	for _, s := range subjects {
		t.Run(s.cluster, func(t *testing.T) {
			c := s.newCase(obsInit(s.container("seed-data", RecencyUnknown)),
				obsRequest(s.container("seed-data", RecencyCurrent), 401,
					tokenDetail("token-broker", ExpiryNone)))
			r := mustMatch(t, DiagnoseToken, c)
			f := r.Findings[0]
			if !strings.HasPrefix(f.Summary, "Init container seed-data (current run) failed") ||
				len(f.Support) != 2 || f.Support[0] != "o2" || f.Support[1] != "o1" {
				t.Errorf("finding %+v", f)
			}
			if next := action(t, r, ActionNextCheck); len(next.Support) != 1 || next.Support[0] != "o2" {
				t.Errorf("next check cites %v", next.Support)
			}
			want := "Token acquisition from token-broker succeeds, init container seed-data exits 0, and the app starts."
			if v := action(t, r, ActionVerification); v.Summary != want {
				t.Errorf("verification %q", v.Summary)
			}
		})
	}
}

// The latest failure in collection order is the one diagnosed.
func TestDiagnoseTokenLatestFailure(t *testing.T) {
	s := subjects[0]
	app := s.container("app", RecencyCurrent)
	r := mustMatch(t, DiagnoseToken, s.newCase(obsRequest(app, 401, tokenDetail("idp", ExpiryReported)),
		obsRequest(app, 401, tokenDetail("idp", ExpiryNone))))
	if r.Findings[0].Code != FindingTokenRejected || r.Findings[0].Support[0] != "o2" ||
		len(r.Evidence) != 1 {
		t.Errorf("finding %+v", r.Findings[0])
	}
}
