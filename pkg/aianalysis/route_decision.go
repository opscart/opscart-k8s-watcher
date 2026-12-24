package aianalysis

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// An outbound HTTP route failure is the only symptom for which OpsCart decides
// locally whether the model may propose a change. investigation.DiagnoseRoute
// makes that decision from the evidence alone. This review keeps the model's
// wording only where it stays within the decision and the supplied evidence.

var (
	pathToken    = regexp.MustCompile(`(?:^|[\s("'])(/[A-Za-z0-9][A-Za-z0-9._~/-]*)`)
	changeAction = regexp.MustCompile(`(?i)^(?:in [^,]+, )?(update|change|configure|set|replace|modify|switch|correct|point|edit|adjust|patch|reconfigure)\b`)
)

// reviewRouteDecision rewrites d in place when the model's proposal exceeds
// what the local route diagnosis establishes.
func reviewRouteDecision(lc localCase, req AnalysisRequest, d *incidentDecision) error {
	r, ok, err := investigation.DiagnoseRoute(lc.Case)
	if !ok {
		return err
	}
	known := evidenceText(req.Evidence)
	fail := observation(r, investigation.CodeRequestFailed)
	d.FindingSources = withEvidenceID(d.FindingSources, lc.number[fail.ID])
	if inventsPath(d.Finding, known) {
		d.Finding = r.Findings[0].Summary
	}
	verify, _ := recommendation(r, investigation.ActionVerification)
	change, justified := recommendation(r, investigation.ActionRemediation)
	if !justified {
		next, _ := recommendation(r, investigation.ActionNextCheck)
		d.ActionKind = "next_check"
		d.Action, d.ActionSources = next.Summary, lc.numbers(next.Support)
		d.Verify = verify.Summary
		return nil
	}
	contract := observation(r, investigation.CodeRouteDeclared)
	d.ActionKind = "remediation"
	d.FindingSources = withEvidenceID(d.FindingSources, lc.number[contract.ID])
	d.ActionSources = withEvidenceID(withEvidenceID(d.ActionSources, lc.number[fail.ID]),
		lc.number[contract.ID])
	if !validRouteChange(d.Action, req.ResourceName, fail.Detail.Path, contract.Detail.Path, known) {
		d.Action = change.Summary
	}
	if !validVerification(d.Verify, fail.Detail, known) {
		d.Verify = verify.Summary
	}
	return nil
}

// validRouteChange accepts the model's own wording of the locally justified
// change: a change verb, the owning caller, both routes, no probe and no path
// that the evidence lacks.
func validRouteChange(action, caller, observed, replacement, known string) bool {
	lower := strings.ToLower(action)
	return changeAction.MatchString(action) && strings.Contains(lower, strings.ToLower(caller)) &&
		strings.Contains(action, observed) && strings.Contains(action, replacement) &&
		!strings.Contains(lower, "probe") && !strings.Contains(lower, "readiness") && !inventsPath(action, known)
}

func validVerification(text string, f investigation.Detail, known string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "ready") && !strings.Contains(lower, "probe") && !inventsPath(text, known) &&
		(strings.Contains(lower, strings.ToLower(f.Dependency)) || (f.Operation != "" && strings.Contains(lower, strings.ToLower(f.Operation))))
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
