package aianalysis

import (
	"encoding/json"
	"strings"
	"testing"
)

// goldenCase is one provider response replayed through decodeIncidentDecision.
type goldenCase struct {
	name     string
	req      AnalysisRequest
	decision map[string]any
}

func goldenRaw(t *testing.T, decision map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// renderDecision is the externally observable result of one decode.
func renderDecision(got *AnalysisResponse, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return strings.Join([]string{"kind=" + got.ActionKind, "confidence=" + string(got.Confidence),
		"finding=" + got.Summary, "action=" + got.Recommendations[0].Action,
		"verify=" + got.Recommendations[0].Rationale,
		"used=" + strings.Join(got.EvidenceUsed, " ")}, "\n")
}

func goldenCases() []goldenCase {
	tok := tokenFixtures
	expired := "detail=invalid_client: client secret expired"
	noContainer := tokenFixture{"", "current", "mock-identity", false}
	noDependency := tokenFixture{"app", "current", "", false}
	route, order := routeFixtures[0], routeFixtures[1]
	withEvidence := func(req AnalysisRequest, items ...EvidenceItem) AnalysisRequest {
		req.Evidence = append(append([]EvidenceItem(nil), req.Evidence...), items...)
		return req
	}
	edit := func(req AnalysisRequest, i int, from, to string) AnalysisRequest {
		req.Evidence = append([]EvidenceItem(nil), req.Evidence...)
		req.Evidence[i].Details = strings.ReplaceAll(req.Evidence[i].Details, from, to)
		return req
	}
	lookup := func(pod, claim, cause string) EvidenceItem {
		return EvidenceItem{Type: EvidenceObservation, Summary: pvcLookupSummary,
			Details: "pod=" + pod + "; claim=" + claim + "; source_unavailable=" + cause}
	}
	vol := volumeDecision("The claim is missing.", "Create the claim.", "The PVC is Bound.")
	tokenExcerpt := EvidenceItem{Type: EvidenceLogExcerpt, Summary: "Excerpt",
		Details: "container=app; run=current\noperation=acquire_token dependency=mock-identity status=401"}
	return []goldenCase{
		{"token unknown current", tok[0].request(tok[0].line("")), unsupportedTokenDecision()},
		{"token unknown previous", tok[1].request(tok[1].line("")), unsupportedTokenDecision()},
		{"token unknown init", tok[2].request(tok[2].line("")), unsupportedTokenDecision()},
		{"token expiry current", tok[0].request(tok[0].line(expired)), unsupportedTokenDecision()},
		{"token expiry init", tok[2].request(tok[2].line(expired)), unsupportedTokenDecision()},
		{"token without container", noContainer.request(noContainer.line("")), unsupportedTokenDecision()},
		{"token without dependency", noDependency.request(noDependency.line("")), unsupportedTokenDecision()},
		{"token latest line wins", tok[0].request(tok[0].line(expired) + "\n" + tok[0].line("")),
			unsupportedTokenDecision()},
		{"ordinary 401", tok[0].request("operation=load_profile dependency=profile-api status=401"),
			unsupportedTokenDecision()},
		{"volume not found", volumeRequest("missing-pvc-lab", "missing-pvc-lab", "opscart-ai-lab",
			"opscart-lab-absent-data", "not_found"), vol},
		{"volume denied", volumeRequest("w", "p1", "ns1", "data", "access_denied"), vol},
		{"volume timed out", volumeRequest("w", "p1", "ns1", "data", "timed_out"), vol},
		{"volume read failed", volumeRequest("w", "p1", "ns1", "data", "read_failed"), vol},
		{"volume denied then not found", withEvidence(volumeRequest("w", "p1", "ns1", "data",
			"access_denied"), lookup("p1", "data", "not_found")), vol},
		{"volume claim present", withEvidence(volumeRequest("w", "p1", "ns1", "data", "not_found"),
			EvidenceItem{Type: EvidenceConfiguration, Summary: pvcLookupSummary,
				Details: "pod=p1; claim=data; phase=Pending"}), vol},
		{"volume without scheduling", edit(volumeRequest("w", "p1", "ns1", "data", "not_found"), 1,
			"reason=FailedScheduling", "reason=Unhealthy"), vol},
		{"volume pod scheduling condition", func() AnalysisRequest {
			req := volumeRequest("w", "p1", "ns1", "data", "not_found")
			req.Evidence[1] = EvidenceItem{Type: EvidenceObservation, Summary: "Pod scheduling",
				Details: "scheduled=false; reason=Unschedulable"}
			return req
		}(), vol},
		{"volume without pod", volumeRequest("w", "", "ns1", "data", "not_found"), vol},
		{"route no contract invented path", route.request(false), routeDecision("remediation",
			"The call to /v2/catalog failed.", "Change /v1/catalog to /v2/catalog.", "Ready.")},
		{"route no contract model finding kept", order.request(false), routeDecision("remediation",
			"The submit_order call to orders-api returned 404.", "Change it.", "Ready.")},
		{"route contract model action kept", order.request(true), routeDecision("remediation",
			"The submit_order request to orders-api /v3/orders returned 404.",
			"In the checkout-worker StatefulSet, change the submit_order route from /v3/orders to /v4/orders.",
			"The submit_order request succeeds and the pod becomes Ready.")},
		{"route contract model action replaced", order.request(true), routeDecision("next_check",
			"The request returned 404.", "Check the readiness probe.", "Probe passes.")},
		{"route contradictory contract", withEvidence(route.request(false), EvidenceItem{
			Type: EvidenceConfiguration, Summary: "Deployed API contract",
			Details: "The deployed mock-catalog serves GET /v2/catalog for load_catalog. It also serves GET /v9/catalog for load_catalog. The catalog-client Deployment owns the caller route configuration."}),
			routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")},
		{"route same route", edit(route.request(true), 4, "/v2/catalog", "/v1/catalog"),
			routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")},
		{"route status 405", edit(route.request(false), 3, "status=404", "status=405"),
			routeDecision("remediation", "The request returned 405.", "Change it.", "Ready.")},
		{"route status 500", edit(route.request(false), 3, "status=404", "status=500"),
			routeDecision("remediation", "The request returned 500.", "Restart the dependency.", "Ready.")},
		{"route inbound", edit(route.request(false), 3, "direction=outbound", "direction=inbound"),
			routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")},
		{"precedence route then token", withEvidence(route.request(false), tokenExcerpt),
			routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")},
		{"precedence route then volume", withEvidence(route.request(false),
			EvidenceItem{Type: EvidenceEvent, Summary: "Pod event", Details: "reason=FailedScheduling"},
			lookup("p1", "data", "not_found")),
			routeDecision("remediation", "The request returned 404.", "Change it.", "Ready.")},
		{"precedence volume then token", withEvidence(volumeRequest("w", "p1", "ns1", "data",
			"not_found"), tokenExcerpt), vol},
		{"low confidence kept", tok[0].request(tok[0].line("")), func() map[string]any {
			d := unsupportedTokenDecision()
			d["confidence"] = "low"
			return d
		}()},
		{"invalid confidence rejected", tok[0].request(tok[0].line("")), func() map[string]any {
			d := unsupportedTokenDecision()
			d["confidence"] = "certain"
			return d
		}()},
		{"invalid action kind rejected", tok[0].request(tok[0].line("")), func() map[string]any {
			d := unsupportedTokenDecision()
			d["action_kind"] = "restart"
			return d
		}()},
		{"unknown source rejected", tok[0].request(tok[0].line("")), func() map[string]any {
			d := unsupportedTokenDecision()
			d["finding_sources"] = []int{9}
			return d
		}()},
		{"unknown field rejected", volumeRequest("w", "p1", "ns1", "data", "not_found"),
			func() map[string]any {
				d := volumeDecision("x", "y", "z")
				d["extra"] = true
				return d
			}()},
	}
}

const withheldChange = withheldAction + unsafeChange + "."

// goldenChanges are the only intended differences from decisionGolden, the
// output captured before DI-02B. The pre-extraction rule cited the first
// failed lookup (denied, item 3) for a finding of absence that only the
// not-found lookup (item 4) supports. AI-01 names the shape failure of an
// unknown field instead of reporting every shape failure alike. The entries
// with withheldChange were accepted as remediation although nothing in the
// evidence supported the change (reviewSafety). The volume entries cited an
// item that says nothing about a claim; the claim's own item is cited instead.
var goldenChanges = map[string]string{
	"unknown field rejected":       "error: AI provider returned invalid structured output: response: field outside the schema",
	"volume denied then not found": "kind=next_check\nconfidence=high\nfinding=Pod p1 in namespace ns1 is unscheduled, and its lookup of claim data returned not found. [2, 4]\naction=Compare the pod's claimName data with the intended release manifest; if it matches, check how the release provisions or references that claim. [4]\nverify=The pod references the intended claim in namespace ns1 and reports PodScheduled=True.\nused=[2, 4] [4]",
	"ordinary 401":                 "kind=next_check\nconfidence=high\nfinding=The service is using an incorrect token. [3]\naction=" + withheldChange + " [3]\nverify=" + defaultVerify + "\nused=[3] [3]",
	"volume claim present":         "kind=next_check\nconfidence=high\nfinding=The claim is missing. [3]\naction=" + withheldChange + " [3]\nverify=" + defaultVerify + "\nused=[3] [3]",
	"volume without scheduling":    "kind=next_check\nconfidence=high\nfinding=The claim is missing. [3]\naction=" + withheldChange + " [3]\nverify=" + defaultVerify + "\nused=[3] [3]",
	"volume without pod":           "kind=next_check\nconfidence=high\nfinding=The claim is missing. [3]\naction=" + withheldChange + " [3]\nverify=" + defaultVerify + "\nused=[3] [3]",
	"route status 500":             "kind=next_check\nconfidence=medium\nfinding=The request returned 500. [4]\naction=" + withheldChange + " [3, 4]\nverify=" + defaultVerify + "\nused=[4] [3, 4]",
	"route inbound":                "kind=next_check\nconfidence=medium\nfinding=The request returned 404. [4]\naction=" + withheldChange + " [3, 4]\nverify=" + defaultVerify + "\nused=[4] [3, 4]",
}

// TestDecisionGolden is the differential test of the extraction: every
// provider response decodes exactly as before, except goldenChanges.
func TestDecisionGolden(t *testing.T) {
	cases := goldenCases()
	if len(cases) != len(decisionGolden) {
		t.Fatalf("%d cases, %d golden outputs", len(cases), len(decisionGolden))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want, ok := decisionGolden[tc.name]
			if !ok {
				t.Fatal("no golden output")
			}
			if changed, ok := goldenChanges[tc.name]; ok {
				want = changed
			}
			if got := renderDecision(decodeIncidentDecision(goldenRaw(t, tc.decision), tc.req)); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
