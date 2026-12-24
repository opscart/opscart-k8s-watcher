package investigation

import (
	"slices"
	"strings"
)

// Route findings and actions.
const (
	FindingRouteRejected FindingCode = "outbound_route_rejected"
	FindingRouteMismatch FindingCode = "outbound_route_mismatch"

	ActionCompareDeployedRoute   ActionCode = "compare_deployed_route"
	ActionChangeDependencyRoute  ActionCode = "change_dependency_route"
	ActionConfirmDependencyRoute ActionCode = "confirm_dependency_route"
)

// DiagnoseRoute reports the latest outbound request that the application said
// a dependency answered as though its route or method did not exist (HTTP
// 404, 405 or 410). A probe failure or an inbound request is not one.
//
// A route change is supported only when configuration owned by the subject
// workload declares exactly one route for the same dependency, operation and
// method, and that route differs from the observed one. Otherwise the result
// is a check against the deployed API, never an inferred replacement. See
// Case for the contract.
func DiagnoseRoute(c Case) (Result, bool, error) {
	if err := c.validate(); err != nil {
		return Result{}, false, err
	}
	fail, ok := c.latest(func(o Observation) bool {
		d := o.Detail
		return o.Code == CodeRequestFailed && o.Source == SourceContainerLog && d.Outbound &&
			d.Dependency != "" && strings.HasPrefix(d.Path, "/") && routeStatus(o.Status) != ""
	})
	if !ok {
		return Result{}, false, nil
	}
	declared, routes := c.declarations(fail)

	d := fail.Detail
	op := ""
	if d.Operation != "" {
		op = " for " + d.Operation
	}
	describe := Finding{ID: "F1", Code: FindingRouteRejected, Basis: BasisDirect,
		Strength: weakest(fail), Target: fail.Target, Support: ids(fail),
		Summary: "The outbound " + d.Method + " request" + op + " to " + d.Dependency + " route " +
			d.Path + " returned HTTP " + routeStatus(fail.Status) + "."}
	verify := Recommendation{Kind: ActionVerification, Code: ActionConfirmDependencyRoute,
		Target: fail.Target, Findings: []string{describe.ID},
		Summary: "The request" + op + " to the confirmed " + d.Dependency +
			" dependency route succeeds and the pod becomes Ready."}

	if len(routes) != 1 || routes[0] == d.Path {
		describe.Limits = []Gap{gap(GapConfigUnknown)}
		if len(routes) > 1 {
			describe.Limits = []Gap{gap(GapConflict, declared...)}
		}
		next := Recommendation{Kind: ActionNextCheck, Code: ActionCompareDeployedRoute,
			Target: fail.Target, Findings: []string{describe.ID}, Support: ids(fail),
			Summary: "Compare the observed dependency route " + d.Method + " " + d.Path + op +
				" on " + d.Dependency + " with the deployed " + d.Dependency + " API."}
		return c.conclude(OutcomePartial, []Finding{describe}, []Recommendation{next, verify}, nil)
	}

	contract := declared[0]
	owner := strings.TrimSpace("the " + c.Target.WorkloadName + " " + c.Target.WorkloadKind)
	mismatch := Finding{ID: "F2", Code: FindingRouteMismatch, Basis: BasisInferred,
		Strength: weakest(fail, contract), Target: c.Target, Support: ids(fail, contract),
		Summary: "Configuration owned by " + owner + " declares route " + routes[0] + op +
			" on " + d.Dependency + ", not the observed " + d.Path + "."}
	change := Recommendation{Kind: ActionRemediation, Code: ActionChangeDependencyRoute,
		Target: c.Target, Findings: []string{describe.ID, mismatch.ID}, Support: ids(fail, contract),
		Summary: "In " + owner + ", change the " + d.Dependency + " route" + op + " from " + d.Path +
			" to " + routes[0] + "."}
	verify.Findings = []string{mismatch.ID}
	return c.conclude(OutcomeSupported, []Finding{describe, mismatch},
		[]Recommendation{change, verify}, nil)
}

// declarations returns the route declarations that apply to the failed
// request, in order, and their distinct routes. One applies only when it is
// configuration, names the same dependency, the same operation when the
// request has one, and the same method when the request has one, and is owned
// by the subject workload.
func (c Case) declarations(fail Observation) ([]Observation, []string) {
	var declared []Observation
	var routes []string
	f := fail.Detail
	for _, o := range c.Evidence {
		d := o.Detail
		if o.Code != CodeRouteDeclared || o.Source != SourceConfig ||
			!strings.HasPrefix(d.Path, "/") || d.Dependency != f.Dependency ||
			(f.Operation != "" && d.Operation != f.Operation) ||
			(f.Method != "" && d.Method != f.Method) ||
			c.Target.WorkloadName == "" || o.Target.WorkloadName != c.Target.WorkloadName {
			continue
		}
		declared = append(declared, o)
		if !slices.Contains(routes, d.Path) {
			routes = append(routes, d.Path)
		}
	}
	return declared, routes
}

// routeStatus names the statuses with which a dependency reports a missing
// route or method.
func routeStatus(status int) string {
	switch status {
	case 404:
		return "404"
	case 405:
		return "405"
	case 410:
		return "410"
	}
	return ""
}
