package investigation

// Configuration and initialization findings and actions.
const (
	FindingConfigMissing FindingCode = "configuration_reference_missing"
	FindingConfigError   FindingCode = "container_config_error"
	FindingCreateError   FindingCode = "container_create_error"
	FindingWaitingOnInit FindingCode = "waiting_on_init_container"

	ActionVerifyConfigReference  ActionCode = "verify_configuration_reference"
	ActionRestoreConfigReference ActionCode = "restore_configuration_reference"
	ActionInspectConfigError     ActionCode = "inspect_container_config_error"
	ActionConfirmCreated         ActionCode = "confirm_container_created"
)

// configuration reports containers Kubernetes cannot create and application
// containers waiting for a failed init container. A missing Secret,
// ConfigMap or key is reported only when Kubernetes named it; neither an
// exit code nor the existence of a reference implies one. No Secret or
// ConfigMap content is ever read or requested.
func (d *diagnosis) configuration() error {
	for _, p := range d.view.pods {
		for _, cv := range p.containers {
			switch {
			case cv.waitingFor("CreateContainerConfigError"):
				d.configError(cv)
			case cv.waitingFor("CreateContainerError"):
				w := *cv.waiting
				i := d.find(tierMechanism, Finding{Code: FindingCreateError, Basis: BasisDirect, Strength: weakest(w),
					Target: cv.target, Support: ids(w), Limits: []Gap{gap(GapCauseUnverified)},
					Summary: cv.noun() + " is waiting with CreateContainerError: the container runtime could not create it."})
				d.inspectStart(cv, w, i)
				d.confirmCreated(cv, i)
			}
		}
		d.waitingOnInit(p)
	}
	return nil
}

func (d *diagnosis) configError(cv *containerView) {
	w := *cv.waiting
	missing, named := latestTimed(cv.missingRefs)
	if !named {
		i := d.find(tierMechanism, Finding{Code: FindingConfigError, Basis: BasisDirect, Strength: weakest(w),
			Target: cv.target, Support: ids(w), Limits: []Gap{gap(GapUnsupported, w)},
			Summary: cv.noun() + " is waiting with CreateContainerConfigError: Kubernetes cannot resolve part of its configuration, and the reported reason is not classified."})
		check := messageCheck(w.Detail.Message, cv.lowerNoun(), d.c.Target.Namespace, cv.image())
		if check == "" {
			check = "Read the waiting message of " + cv.lowerNoun() + " in the pod's description" +
				" to identify the configuration Kubernetes could not resolve."
		}
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectConfigError, Target: cv.target, Support: ids(w),
			Command: describeCommand(cv.pod), Summary: check}, i)
		d.confirmCreated(cv, i)
		return
	}
	ref := missing.Detail.Resource
	object := ref.Kind + " " + ref.Name
	what := object + " not found in namespace " + d.c.Target.Namespace
	if missing.Detail.Reason == ConfigKeyMissing {
		what = "key " + missing.Detail.Key + " not found in " + object
	}
	i := d.find(tierMechanism, Finding{Code: FindingConfigMissing, Basis: BasisDirect, Strength: weakest(w, missing),
		Target: cv.target, Support: ids(w, missing), Limits: []Gap{gap(GapConfigUnknown)},
		Summary: "Kubernetes cannot create " + cv.lowerNoun() + ": it reports " + what + "."})
	check := "Verify that " + object + " exists in namespace " + d.c.Target.Namespace
	fix := "Create or restore " + object + " in namespace " + d.c.Target.Namespace + " from its approved source"
	if missing.Detail.Reason == ConfigKeyMissing {
		check += " with key " + missing.Detail.Key
		fix = "Add key " + missing.Detail.Key + " to " + object + " from its approved source"
	}
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionVerifyConfigReference, Target: cv.target, Support: ids(missing),
		Summary: check + ", and that " + cv.lowerNoun() + "'s reference names it as intended; do not read or copy its values."}, i)
	d.act(Recommendation{Kind: ActionRemediation, Code: ActionRestoreConfigReference, Target: cv.target, Support: ids(missing),
		Limits:  []Gap{gap(GapConfigUnknown)},
		Summary: fix + ", or correct " + cv.lowerNoun() + "'s reference if the name is wrong."}, i)
	d.confirmCreated(cv, i)
}

func (d *diagnosis) confirmCreated(cv *containerView, i int) {
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmCreated, Target: cv.target,
		Summary: cv.noun() + " leaves " + cv.waiting.Detail.Reason + " and starts."}, i)
}

// waitingOnInit relates application containers waiting in PodInitializing to
// the first init container that has not completed. The init container's own
// failure is reported by its family; this finding only says where to look.
func (d *diagnosis) waitingOnInit(p *podView) {
	init, failure, ok := failedInit(p)
	if !ok {
		return
	}
	for _, cv := range p.containers {
		if cv.role != nil || !cv.waitingFor("PodInitializing") {
			continue
		}
		w := *cv.waiting
		support := []Observation{w, *init.role, failure}
		d.find(tierSupporting, Finding{Code: FindingWaitingOnInit, Basis: BasisInferred,
			Strength: weakest(support...), Target: p.target, Support: ids(support...),
			Summary: "Container " + cv.name + " has not started because init container " + init.name +
				" has not completed; investigate " + init.name + ", not " + cv.name + ", which has no run of its own yet."})
	}
}

// failedInit returns the first init container, in collection order, whose
// latest run ended with a non-zero or unreported exit, or that waits for a
// reason that reports a failure.
func failedInit(p *podView) (*containerView, Observation, bool) {
	for _, cv := range p.containers {
		if cv.role == nil {
			continue
		}
		if run := cv.lastRun(); run != nil && (!run.Detail.ExitCodeKnown || run.Detail.ExitCode != 0) {
			return cv, *run, true
		}
		if cv.waitingFor("CrashLoopBackOff", "RunContainerError", "CreateContainerConfigError",
			"CreateContainerError", "ImagePullBackOff", "ErrImagePull", "InvalidImageName") {
			return cv, *cv.waiting, true
		}
	}
	return nil, Observation{}, false
}
