package investigation

// Volume findings and actions.
const (
	FindingClaimNotFound FindingCode = "unscheduled_claim_not_found"
	FindingClaimUnknown  FindingCode = "unscheduled_claim_existence_unknown"

	ActionCompareClaimName    ActionCode = "compare_claim_name"
	ActionVerifyClaimExists   ActionCode = "verify_claim_exists"
	ActionConfirmPodScheduled ActionCode = "confirm_pod_scheduled"
)

// DiagnoseVolume reports an unscheduled pod whose referenced claim was not
// shown to exist. It applies when a lookup of a claim failed, no lookup found
// that claim, the lookup names its pod, and the pod's condition or a
// FailedScheduling event shows it unscheduled. Only a not-found lookup
// establishes absence; a denied, timed-out or failed lookup leaves existence
// unknown. The intended storage and its owner are never in the evidence, so
// creating, renaming, switching or deleting a claim is never recommended.
// See Case for the contract.
func DiagnoseVolume(c Case) (Result, bool, error) {
	if err := c.validate(); err != nil {
		return Result{}, false, err
	}
	lookup, ok := c.first(func(o Observation) bool {
		return (o.Code == CodeClaimNotFound || o.Code == CodeClaimLookupFailed) &&
			o.Detail.Resource.Name != ""
	})
	if !ok || lookup.Target.PodName == "" {
		return Result{}, false, nil
	}
	claim := lookup.Detail.Resource.Name
	sameClaim := func(code Code) func(Observation) bool {
		return func(o Observation) bool {
			return o.Code == code && o.Detail.Resource.Name == claim && agree(o.Target, lookup.Target)
		}
	}
	if _, present := c.first(sameClaim(CodeClaimFound)); present {
		return Result{}, false, nil
	}
	scheduling, ok := c.first(func(o Observation) bool {
		return (o.Code == CodeSchedulingFailed || o.Code == CodePodUnscheduled) &&
			agree(o.Target, lookup.Target)
	})
	if !ok {
		return Result{}, false, nil
	}

	ns, pod := c.Target.Namespace, lookup.Target.PodName
	check := claimCommand(lookup.Target, claim)
	verify := Recommendation{Kind: ActionVerification, Code: ActionConfirmPodScheduled,
		Target: lookup.Target, Findings: []string{"F1"},
		Summary: "The pod references the intended claim in namespace " + ns +
			" and reports PodScheduled=True."}
	if absent, ok := c.first(sameClaim(CodeClaimNotFound)); ok {
		f := Finding{ID: "F1", Code: FindingClaimNotFound, Basis: BasisDirect,
			Strength: weakest(scheduling, absent), Target: lookup.Target,
			Support: ids(scheduling, absent), Limits: []Gap{gap(GapConfigUnknown)},
			Summary: "Pod " + pod + " in namespace " + ns +
				" is unscheduled, and its lookup of claim " + claim + " returned not found."}
		next := Recommendation{Kind: ActionNextCheck, Code: ActionCompareClaimName,
			Target: lookup.Target, Findings: []string{f.ID}, Support: ids(absent),
			Limits: []Gap{gap(GapConfigUnknown)}, Command: check,
			Summary: "Compare the pod's claimName " + claim + " with the intended release manifest;" +
				" if it matches, check how the release provisions or references that claim."}
		return c.conclude(OutcomeSupported, []Finding{f}, []Recommendation{next, verify}, nil)
	}
	f := Finding{ID: "F1", Code: FindingClaimUnknown, Basis: BasisDirect,
		Strength: weakest(scheduling, lookup), Target: lookup.Target,
		Support: ids(scheduling, lookup), Limits: []Gap{gap(lookupGap(lookup), lookup)},
		Summary: "Pod " + pod + " in namespace " + ns + " is unscheduled, and the existence of claim " +
			claim + " is unknown because its lookup was " + lookupOutcome(lookup) + "."}
	next := Recommendation{Kind: ActionNextCheck, Code: ActionVerifyClaimExists,
		Target: lookup.Target, Findings: []string{f.ID}, Support: ids(lookup), Command: check,
		Summary: "Ask an operator with existing read access to verify whether claim " + claim +
			" exists in namespace " + ns + "."}
	return c.conclude(OutcomePartial, []Finding{f}, []Recommendation{next, verify}, nil)
}

// claimCommand is the read-only check of one claim a pod references: it
// shows whether the claim exists, with its phase and events, under the
// operator's own access. A name that is not an object name proposes none.
func claimCommand(t Target, claim string) Command {
	if !objectName(claim) {
		return Command{}
	}
	return Command{Verb: VerbDescribe, Kind: "pvc", Name: claim, Namespace: t.Namespace}
}

// Lookup failure causes, as the dashboard's evidence collector names them.
const (
	causeDenied   = "access_denied"
	causeTimedOut = "timed_out"
)

func lookupGap(o Observation) GapCode {
	switch o.Detail.Reason {
	case causeDenied:
		return GapAccessDenied
	case causeTimedOut:
		return GapReadTimeout
	}
	return GapReadFailed
}

func lookupOutcome(o Observation) string {
	switch o.Detail.Reason {
	case causeDenied:
		return "denied"
	case causeTimedOut:
		return "timed out"
	}
	return "unavailable (" + o.Detail.Reason + ")"
}
