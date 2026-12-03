package aianalysis

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// An outbound HTTP route failure is the only symptom for which OpsCart decides
// locally whether the model may propose a change. The model's action_kind is a
// proposal; this review makes the displayed action and label follow the evidence.

// routeFailure is the application's own report of an outbound request that the
// dependency answered as though the route or method does not exist.
type routeFailure struct {
	evidenceID                           int
	operation, dependency, method, route string
	status                               int
}

var (
	deployedRoutePattern = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE)\s+(/[A-Za-z0-9._~/-]*[A-Za-z0-9_~-]|/)`)
	sentenceBoundary     = regexp.MustCompile(`[.;]\s|\n`)
	pathToken            = regexp.MustCompile(`(?:^|[\s("'])(/[A-Za-z0-9][A-Za-z0-9._~/-]*)`)
	changeAction         = regexp.MustCompile(`(?i)^(?:in [^,]+, )?(update|change|configure|set|replace|modify|switch|correct|point|edit|adjust|patch|reconfigure)\b`)
)

// observedRouteFailure returns the most recent route failure in the log excerpts.
func observedRouteFailure(evidence []EvidenceItem) (routeFailure, bool) {
	var found routeFailure
	ok := false
	for i, item := range evidence {
		if item.Type != EvidenceLogExcerpt {
			continue
		}
		for _, line := range strings.Split(item.Details, "\n") {
			fields := map[string]string{}
			for _, part := range strings.Fields(line) {
				if key, value, cut := strings.Cut(part, "="); cut {
					fields[key] = value
				}
			}
			status, _ := strconv.Atoi(fields["status"])
			if fields["direction"] != "outbound" || fields["dependency"] == "" || !strings.HasPrefix(fields["route"], "/") ||
				(status != 404 && status != 405 && status != 410) {
				continue
			}
			found = routeFailure{i + 1, fields["operation"], fields["dependency"], fields["method"], fields["route"], status}
			ok = true
		}
	}
	return found, ok
}

// deployedRoute returns the replacement route only when configuration evidence
// names the same dependency and operation, states exactly one route for the
// observed method that differs from the observed one, and says the failing
// workload owns the change. Log text is never a source for any of these.
func deployedRoute(req AnalysisRequest, f routeFailure) (route string, evidenceID int, ok bool) {
	for i, item := range req.Evidence {
		if item.Type != EvidenceConfiguration {
			continue
		}
		lower := strings.ToLower(item.Details)
		if !strings.Contains(lower, strings.ToLower(f.dependency)) ||
			(f.operation != "" && !strings.Contains(lower, strings.ToLower(f.operation))) ||
			!namesOwner(lower, req.ResourceName) {
			continue
		}
		for _, m := range deployedRoutePattern.FindAllStringSubmatch(item.Details, -1) {
			if f.method != "" && m[1] != f.method {
				continue
			}
			if route != "" && route != m[2] {
				return "", 0, false // contradictory contract
			}
			route = m[2]
			if evidenceID == 0 {
				evidenceID = i + 1
			}
		}
	}
	return route, evidenceID, route != "" && route != f.route
}

// namesOwner requires one sentence that names the caller together with ownership.
func namesOwner(lowerDetails, caller string) bool {
	if caller == "" {
		return false
	}
	caller = strings.ToLower(caller)
	for _, sentence := range sentenceBoundary.Split(lowerDetails, -1) {
		if strings.Contains(sentence, caller) && strings.Contains(sentence, " own") {
			return true
		}
	}
	return false
}

// reviewRouteDecision rewrites d in place when the model's proposal exceeds
// what the supplied evidence establishes.
func reviewRouteDecision(req AnalysisRequest, d *incidentDecision) {
	f, ok := observedRouteFailure(req.Evidence)
	if !ok {
		return
	}
	known := evidenceText(req.Evidence)
	d.FindingSources = withEvidenceID(d.FindingSources, f.evidenceID)
	if inventsPath(d.Finding, known) {
		d.Finding = f.describe()
	}
	replacement, contractID, justified := deployedRoute(req, f)
	if !justified {
		d.ActionKind = "next_check"
		d.Action = fmt.Sprintf("Compare the observed dependency route %s %s%s on %s with the deployed %s API.", f.method, f.route, f.forOperation(), f.dependency, f.dependency)
		d.ActionSources = []int{f.evidenceID}
		d.Verify = f.verification()
		return
	}
	d.ActionKind = "remediation"
	d.FindingSources = withEvidenceID(d.FindingSources, contractID)
	d.ActionSources = withEvidenceID(withEvidenceID(d.ActionSources, f.evidenceID), contractID)
	if !validRouteChange(d.Action, req.ResourceName, f.route, replacement, known) {
		owner := strings.TrimSpace("the " + req.ResourceName + " " + req.ResourceKind)
		d.Action = fmt.Sprintf("In %s, change the %s route%s from %s to %s.", owner, f.dependency, f.forOperation(), f.route, replacement)
	}
	if !validVerification(d.Verify, f, known) {
		d.Verify = f.verification()
	}
}

func (f routeFailure) forOperation() string {
	if f.operation == "" {
		return ""
	}
	return " for " + f.operation
}

func (f routeFailure) describe() string {
	return fmt.Sprintf("The outbound %s request%s to %s route %s returned HTTP %d.", f.method, f.forOperation(), f.dependency, f.route, f.status)
}

func (f routeFailure) verification() string {
	return fmt.Sprintf("The request%s to the confirmed %s dependency route succeeds and the pod becomes Ready.", f.forOperation(), f.dependency)
}

func validRouteChange(action, caller, observed, replacement, known string) bool {
	lower := strings.ToLower(action)
	return changeAction.MatchString(action) && strings.Contains(lower, strings.ToLower(caller)) &&
		strings.Contains(action, observed) && strings.Contains(action, replacement) &&
		!strings.Contains(lower, "probe") && !strings.Contains(lower, "readiness") && !inventsPath(action, known)
}

func validVerification(text string, f routeFailure, known string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "ready") && !strings.Contains(lower, "probe") && !inventsPath(text, known) &&
		(strings.Contains(lower, strings.ToLower(f.dependency)) || (f.operation != "" && strings.Contains(lower, strings.ToLower(f.operation))))
}

// inventsPath reports a URL path in text that no evidence item supplied.
func inventsPath(text, known string) bool {
	for _, m := range pathToken.FindAllStringSubmatch(text, -1) {
		if !strings.Contains(known, strings.TrimRight(m[1], "./-")) {
			return true
		}
	}
	return false
}

func evidenceText(evidence []EvidenceItem) string {
	var b strings.Builder
	for _, item := range evidence {
		b.WriteString(item.Summary + "\n" + item.Details + "\n")
	}
	return b.String()
}

func withEvidenceID(ids []int, id int) []int {
	for _, existing := range ids {
		if existing == id {
			return ids
		}
	}
	return append(append([]int(nil), ids...), id)
}
