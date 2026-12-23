package aianalysis

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// T19: the local diagnosis needs no provider. It is computed from the same
// request whether the provider is absent or returns malformed output, which
// the AI workflow still rejects.
func TestLocalDiagnosisIndependentOfProvider(t *testing.T) {
	f := tokenFixtures[0]
	req := f.request(f.line("detail=invalid_client: client secret expired"))
	for name, raw := range map[string]string{
		"malformed JSON": `{"finding":`,
		"wrong shape":    `{"answer":"rotate the secret"}`,
		"invalid kind":   `{"finding":"x","finding_sources":[3],"action_kind":"restart","action":"y","action_sources":[3],"verify":"z","confidence":"high"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeIncidentDecision(raw, req); !errors.Is(err, errInvalidStructuredResponse) {
				t.Fatalf("provider output accepted: %v", err)
			}
			lc, ok := newLocalCase(req, time.Now())
			if !ok {
				t.Fatal("no local case")
			}
			r, matched, err := investigation.DiagnoseToken(lc.Case)
			if err != nil || !matched || r.Validate() != nil {
				t.Fatalf("matched=%v err=%v", matched, err)
			}
			if r.Findings[0].Code != investigation.FindingTokenExpiryReported {
				t.Errorf("finding %s", r.Findings[0].Code)
			}
		})
	}
}

// Each derived observation records the request item it came from, and local
// citations translate back to the provider's numbering.
func TestLocalCaseProvenance(t *testing.T) {
	f := tokenFixtures[2]
	lc, ok := newLocalCase(f.request(f.line("")), time.Now())
	if !ok || len(lc.Evidence) != 2 {
		t.Fatalf("observations %+v", lc.Evidence)
	}
	for _, o := range lc.Evidence {
		n := lc.number[o.ID]
		if len(o.Support) != 1 || o.Support[0] != "e"+string(rune('0'+n)) {
			t.Errorf("%s from item %d cites %v", o.ID, n, o.Support)
		}
	}
	r, _, _ := investigation.DiagnoseToken(lc.Case)
	if got := lc.numbers(r.Findings[0].Support); len(got) != 2 || got[0] != 3 || got[1] != 2 {
		t.Errorf("finding cites items %v", got)
	}
}

// Evidence a local rule cannot accept rejects the provider decision instead
// of leaving it unreviewed, and the error does not echo the evidence.
func TestLocalReviewRejectsUnacceptableEvidence(t *testing.T) {
	f := tokenFixture{"app", "current", "idp-é-secretvalue", false}
	_, err := decodeIncidentDecision(goldenRaw(t, unsupportedTokenDecision()), f.request(f.line("")))
	var invalid *DecisionValidationError
	if !errors.As(err, &invalid) || invalid.field != "evidence" || strings.Contains(err.Error(), "secretvalue") {
		t.Fatalf("err = %v", err)
	}
}

// The local rules diagnose namespaced pod evidence; without a namespace the
// provider decision is not diagnosed locally, but its advice is still held to
// what the evidence supports.
func TestLocalReviewNeedsNamespace(t *testing.T) {
	f := tokenFixtures[0]
	req := f.request(f.line(""))
	req.Namespace = ""
	got, err := decodeIncidentDecision(goldenRaw(t, unsupportedTokenDecision()), req)
	if err != nil || got.ActionKind != "next_check" || !strings.HasPrefix(got.Recommendations[0].Action, withheldChange) ||
		!strings.HasPrefix(got.Summary, "The service is using an incorrect token.") {
		t.Fatalf("kind=%v err=%v", got, err)
	}
}
