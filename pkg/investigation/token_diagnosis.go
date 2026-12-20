package investigation

// tokenOperation is the operation label the dashboard's log classifier and
// excerpt sanitizer assign to token acquisition.
const tokenOperation = "acquire_token"

// Token findings and actions.
const (
	FindingTokenRejected       FindingCode = "token_acquisition_rejected"
	FindingTokenExpiryReported FindingCode = "token_rejected_expiry_reported"

	ActionConfirmCredentialExpiry ActionCode = "confirm_credential_expiry"
	ActionConfirmTokenAcquisition ActionCode = "confirm_token_acquisition"
)

// DiagnoseToken reports the latest token acquisition the application said a
// dependency rejected with HTTP 401. Any other failed request, including
// another 401, is no token failure. The report establishes the operation,
// dependency and status, and a credential expiry only when the application
// stated one. A simulated expiry is acknowledged as simulated and never
// treated as an actual expiry. It never establishes why the request was rejected, which
// credential or Secret is involved, who owns it, or that the rejection
// restarted the container. A pod specification that runs the failing
// container as an init container changes the attribution and verification.
// See Case for the contract.
func DiagnoseToken(c Case) (Result, bool, error) {
	if err := c.validate(); err != nil {
		return Result{}, false, err
	}
	fail, ok := c.latest(func(o Observation) bool {
		return o.Code == CodeRequestFailed && o.Source == SourceContainerLog &&
			o.Status == 401 && o.Detail.Operation == tokenOperation
	})
	if !ok {
		return Result{}, false, nil
	}
	name := fail.Target.Container
	role, init := c.latest(func(o Observation) bool {
		return o.Code == CodeInitContainer && name != "" && o.Target.Container == name &&
			agree(o.Target, fail.Target)
	})
	support := []Observation{fail}
	if init {
		support = append(support, role)
	}

	target := fail.Detail.Dependency
	if target == "" {
		target = "its identity provider"
	}
	subject := "Container " + name
	switch {
	case name == "":
		subject = "A container"
	case init:
		subject = "Init container " + name
	}
	switch fail.Target.Recency {
	case RecencyCurrent:
		subject += " (current run)"
	case RecencyPrevious:
		subject += " (previous run)"
	}
	f := Finding{ID: "F1", Code: FindingTokenRejected, Basis: BasisDirect,
		Strength: weakest(support...), Target: fail.Target, Support: ids(support...),
		Summary: subject + " failed " + tokenOperation + " against " + target +
			" with HTTP 401, and the rejection reason is unknown.",
		Limits: []Gap{gap(GapCauseUnverified)}}
	next := Recommendation{Kind: ActionNextCheck, Code: ActionCode(CheckIdentityProvider),
		Target: fail.Target, Findings: []string{f.ID}, Support: ids(fail),
		Summary: "Check the identity provider's diagnostic for this failed " + tokenOperation +
			" request to " + target + " to identify the rejection reason."}
	outcome := OutcomePartial
	if fail.Detail.Expiry == ExpirySimulated {
		// A fault drill's expiry is acknowledged as simulated; it says
		// nothing about the real credential, so the reason stays unknown.
		f.Summary = subject + " failed " + tokenOperation + " against " + target +
			" with HTTP 401. The application reported a simulated client secret expiry from a fault drill," +
			" which does not show that the actual credential expired; the rejection reason is unknown."
		next.Summary = "Check the identity provider's diagnostic for this failed " + tokenOperation +
			" request to " + target + " and whether the simulated expiry is still being injected;" +
			" do not rotate the credential on the strength of a simulated expiry."
	}
	if fail.Detail.Expiry == ExpiryReported {
		// The application's statement names expiry; where the credential is
		// configured, its version and its owner stay unknown.
		f.Code, f.Limits = FindingTokenExpiryReported, []Gap{gap(GapConfigUnknown)}
		f.Summary = subject + " failed " + tokenOperation + " against " + target +
			" with HTTP 401, and the application reported that the client secret expired."
		next.Code = ActionConfirmCredentialExpiry
		next.Summary = "Identify the credential the workload actually uses for " + target +
			" and confirm its expiry or deployed version; rotate it only if that confirms expiry."
		outcome = OutcomeSupported
	}
	verify := Recommendation{Kind: ActionVerification, Code: ActionConfirmTokenAcquisition,
		Target: fail.Target, Findings: []string{f.ID},
		Summary: "Token acquisition from " + target + " succeeds and the pod becomes Ready."}
	if init {
		verify.Summary = "Token acquisition from " + target + " succeeds, init container " + name +
			" exits 0, and the app starts."
	}
	return c.conclude(outcome, []Finding{f}, []Recommendation{next, verify}, nil)
}
