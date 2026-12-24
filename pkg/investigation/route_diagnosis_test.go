package investigation

import (
	"strings"
	"testing"
)

func customerFailure(s subjectFixture, status int) Observation {
	return obsRequest(s.container("app", RecencyCurrent), status, Detail{Outbound: true,
		Operation: "get_customer", Dependency: "customer-service", Method: "GET", Path: "/customers/v1"})
}

// T09: without an owned contract the result names the failed request and
// checks the deployed API; it never offers a replacement route.
func TestDiagnoseRouteWithoutContract(t *testing.T) {
	for _, status := range []int{404, 405, 410} {
		for _, s := range subjects {
			t.Run(s.cluster, func(t *testing.T) {
				r := mustMatch(t, DiagnoseRoute, s.newCase(customerFailure(s, status)))
				assertRouteCheck(t, r, GapConfigUnknown)
				want := "The outbound GET request for get_customer to customer-service route /customers/v1 returned HTTP " +
					routeStatus(status) + "."
				if r.Findings[0].Summary != want {
					t.Errorf("summary %q", r.Findings[0].Summary)
				}
				want = "Compare the observed dependency route GET /customers/v1 for get_customer on customer-service with the deployed customer-service API."
				if next := action(t, r, ActionNextCheck); next.Summary != want {
					t.Errorf("next check %q", next.Summary)
				}
			})
		}
	}
}

// T10: one owned declaration of a different route for the same dependency,
// operation and method supports the change.
func TestDiagnoseRouteVerifiedReplacement(t *testing.T) {
	for _, s := range subjects {
		t.Run(s.cluster, func(t *testing.T) {
			r := mustMatch(t, DiagnoseRoute, s.newCase(customerFailure(s, 404),
				obsRoute(s.owner(), "customer-service", "get_customer", "GET", "/customers/v2")))
			if r.Outcome != OutcomeSupported || len(r.Findings) != 2 ||
				r.Findings[1].Basis != BasisInferred || r.Findings[1].Strength != StrengthDocumented {
				t.Fatalf("findings %+v outcome %s", r.Findings, r.Outcome)
			}
			change := action(t, r, ActionRemediation)
			want := "In the " + s.workload + " " + s.kind +
				", change the customer-service route for get_customer from /customers/v1 to /customers/v2."
			if change.Summary != want || len(change.Findings) != 2 || len(change.Support) != 2 {
				t.Errorf("remediation %+v", change)
			}
			if hasAction(r, ActionNextCheck) {
				t.Error("a supported change needs no next check")
			}
		})
	}
}

// T11, T13 and other unsupported contracts stay a check: another dependency,
// operation or method, no or foreign ownership, the observed route, or
// incompatible routes.
func TestDiagnoseRouteUnsupportedContract(t *testing.T) {
	s := subjects[0]
	declare := func(dependency, operation, method, path string) Observation {
		return obsRoute(s.owner(), dependency, operation, method, path)
	}
	for name, decl := range map[string][]Observation{
		"other dependency": {declare("billing-service", "get_customer", "GET", "/customers/v2")},
		"other operation":  {declare("customer-service", "list_customers", "GET", "/customers/v2")},
		"other method":     {declare("customer-service", "get_customer", "POST", "/customers/v2")},
		"same route":       {declare("customer-service", "get_customer", "GET", "/customers/v1")},
		"no owner": {obsRoute(s.scope(), "customer-service", "get_customer", "GET",
			"/customers/v2")},
		"log text": {{Code: CodeRouteDeclared, Source: SourceContainerLog,
			Strength: StrengthReported, Target: s.owner(), Detail: Detail{Dependency: "customer-service",
				Operation: "get_customer", Method: "GET", Path: "/customers/v2"}}},
	} {
		t.Run(name, func(t *testing.T) {
			r := mustMatch(t, DiagnoseRoute, s.newCase(append([]Observation{customerFailure(s, 404)},
				decl...)...))
			assertRouteCheck(t, r, GapConfigUnknown)
		})
	}
	t.Run("conflicting routes", func(t *testing.T) {
		r := mustMatch(t, DiagnoseRoute, s.newCase(customerFailure(s, 404),
			declare("customer-service", "get_customer", "GET", "/customers/v2"),
			declare("customer-service", "get_customer", "GET", "/customers/v3")))
		assertRouteCheck(t, r, GapConflict)
		if l := r.Findings[0].Limits[0]; len(l.Support) != 2 || len(r.Evidence) != 3 {
			t.Errorf("conflict must cite both declarations: %+v", l)
		}
		r.Outcome = OutcomeSupported
		if r.Validate() == nil {
			t.Error("conflicting evidence validated as supported")
		}
	})
	t.Run("owned by another workload", func(t *testing.T) {
		other := s.owner()
		other.WorkloadName = "other-client"
		_, ok, err := DiagnoseRoute(s.newCase(customerFailure(s, 404),
			obsRoute(other, "customer-service", "get_customer", "GET", "/customers/v2")))
		if ok || err == nil {
			t.Fatalf("matched=%v err=%v", ok, err)
		}
	})
}

// T12: inbound requests, probes and non-route statuses are no route failure.
func TestDiagnoseRouteIgnoresOtherFailures(t *testing.T) {
	s := subjects[1]
	app := s.container("app", RecencyCurrent)
	inbound := customerFailure(s, 404)
	inbound.Detail.Outbound = false
	noPath := customerFailure(s, 404)
	noPath.Detail.Path = ""
	for name, o := range map[string]Observation{
		"inbound probe": {Code: CodeProbeFailed, Source: SourceKubeletEvent,
			Strength: StrengthObserved, Target: app, Status: 404, Detail: Detail{Path: "/healthz"}},
		"inbound request": inbound,
		"no route":        noPath,
		"status 500":      customerFailure(s, 500),
		"status 401":      customerFailure(s, 401),
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseRoute, s.newCase(o)) })
	}
}

func assertRouteCheck(t *testing.T, r Result, limit GapCode) {
	t.Helper()
	f := r.Findings[0]
	if len(r.Findings) != 1 || f.Code != FindingRouteRejected || r.Outcome != OutcomePartial ||
		!hasLimit(f.Limits, limit) || hasAction(r, ActionRemediation) {
		t.Fatalf("findings %+v outcome %s", r.Findings, r.Outcome)
	}
	next := action(t, r, ActionNextCheck)
	if next.Code != ActionCompareDeployedRoute {
		t.Errorf("next check %s", next.Code)
	}
	for _, a := range r.Recommendations {
		if strings.Contains(a.Summary+f.Summary, "/customers/v2") ||
			strings.Contains(a.Summary+f.Summary, "/customers/v3") {
			t.Errorf("invented replacement in %q", a.Summary)
		}
	}
}
