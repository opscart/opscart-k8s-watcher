package aianalysis

import (
	"fmt"
	"strings"
)

// pvcLookupSummary is the summary of the per-claim items built by the dashboard's
// investigation evidence collector; a failed lookup carries source_unavailable.
const pvcLookupSummary = "Referenced persistent volume claim"

type claimLookup struct {
	evidenceID       int
	pod, claim       string
	unavailableCause string // empty when the claim itself was read
}

// unresolvedClaim returns a claim the pod references whose existence was not
// established as present, plus whether another item proves it absent.
func unresolvedClaim(evidence []EvidenceItem) (claimLookup, bool, bool) {
	var result claimLookup
	found, absent := false, false
	present := map[string]bool{}
	for i, item := range evidence {
		if item.Summary != pvcLookupSummary {
			continue
		}
		fields := detailFields(item.Details)
		claim := fields["claim"]
		if claim == "" {
			continue
		}
		cause := fields["source_unavailable"]
		if cause == "" {
			present[claim] = true
			continue
		}
		if !found {
			result, found = claimLookup{i + 1, fields["pod"], claim, cause}, true
		}
		if cause == "not_found" && result.claim == claim {
			result.unavailableCause = cause
		}
	}
	absent = found && result.unavailableCause == "not_found"
	return result, absent, found && !present[result.claim]
}

func detailFields(details string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Split(details, ";") {
		if key, value, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			fields[key] = value
		}
	}
	return fields
}

// schedulingEvidenceID finds the Kubernetes report that the pod is unscheduled.
func schedulingEvidenceID(evidence []EvidenceItem) int {
	for i, item := range evidence {
		switch {
		case item.Type == EvidenceEvent && strings.Contains(item.Details, "reason=FailedScheduling"):
			return i + 1
		case item.Summary == "Pod scheduling" && strings.Contains(item.Details, "scheduled=false"):
			return i + 1
		}
	}
	return 0
}

// reviewVolumeDecision replaces the model's decision for an unscheduled pod whose
// claim lookup failed. The intended storage and its owner are never in the
// evidence, so creating or swapping a claim is never supported.
func reviewVolumeDecision(req AnalysisRequest, d *incidentDecision) {
	lookup, absent, unresolved := unresolvedClaim(req.Evidence)
	scheduling := schedulingEvidenceID(req.Evidence)
	if !unresolved || scheduling == 0 || lookup.pod == "" {
		return
	}
	ns := req.Namespace
	d.ActionKind = "next_check"
	d.FindingSources = []int{scheduling, lookup.evidenceID}
	d.ActionSources = []int{lookup.evidenceID}
	d.Verify = fmt.Sprintf("The pod references the intended claim in namespace %s and reports PodScheduled=True.", ns)
	if absent {
		d.Finding = fmt.Sprintf("Pod %s in namespace %s is unscheduled, and its lookup of claim %s returned not found.", lookup.pod, ns, lookup.claim)
		d.Action = fmt.Sprintf("Compare the pod's claimName %s with the intended release manifest; if it matches, check how the release provisions or references that claim.", lookup.claim)
		return
	}
	d.Finding = fmt.Sprintf("Pod %s in namespace %s is unscheduled, and the existence of claim %s is unknown because its lookup was %s.", lookup.pod, ns, lookup.claim, lookupOutcome(lookup.unavailableCause))
	d.Action = fmt.Sprintf("Ask an operator with existing read access to verify whether claim %s exists in namespace %s.", lookup.claim, ns)
}

func lookupOutcome(cause string) string {
	switch cause {
	case "access_denied":
		return "denied"
	case "timed_out":
		return "timed out"
	default:
		return "unavailable (" + cause + ")"
	}
}
