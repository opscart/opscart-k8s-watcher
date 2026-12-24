package investigation

import "strings"

// Image findings and actions.
const (
	FindingImagePull    FindingCode = "image_pull_failed"
	FindingImageInvalid FindingCode = "image_reference_invalid"

	ActionVerifyRegistryAccess  ActionCode = "verify_registry_access"
	ActionVerifyImageReference  ActionCode = "verify_image_reference"
	ActionCorrectImageReference ActionCode = "correct_image_reference"
	ActionVerifyRegistryDNS     ActionCode = "verify_registry_dns"
	ActionVerifyRegistryNetwork ActionCode = "verify_registry_network"
	ActionVerifyRegistryTLS     ActionCode = "verify_registry_certificate"
	ActionCheckRegistryLimit    ActionCode = "check_registry_rate_limit"
	ActionInspectPullError      ActionCode = "inspect_pull_error"
	ActionConfirmImagePulled    ActionCode = "confirm_image_pulled"
)

// image reports a container waiting because its image cannot be pulled. The
// waiting reason establishes the failure and Kubernetes' retry backoff; the
// latest pull failure event, classified by the adapter, establishes the
// registry's answer. Recommendations follow that answer only: pull secrets
// are named, never read, and an image is corrected only when the registry
// reported it missing.
func (d *diagnosis) image() error {
	for _, p := range d.view.pods {
		for _, cv := range p.containers {
			switch {
			case cv.waitingFor("ImagePullBackOff", "ErrImagePull"):
				d.pull(cv)
			case cv.waitingFor("InvalidImageName"):
				d.invalidImage(cv)
			}
		}
	}
	return nil
}

func (d *diagnosis) pull(cv *containerView) {
	w := *cv.waiting
	image := ""
	if cv.spec != nil {
		image = cv.spec.Detail.Image
	}
	event, evented := latestTimed(cv.pulls)
	if image == "" && evented {
		image = event.Detail.Image
	}
	subject := "Kubernetes cannot pull the image for container " + cv.name
	if image != "" {
		subject = "Kubernetes cannot pull image " + image + " for container " + cv.name
	}
	summary := subject + ": it is waiting with " + w.Detail.Reason
	if w.Detail.Reason == "ImagePullBackOff" {
		summary += ", which delays further pull attempts"
	}
	support := []Observation{w}
	var limits []Gap
	if evented {
		support = append(support, event)
		summary += "; the latest pull failure" + atPhrase(event.EvidenceAt) + " was " + pullPhrase(event) + "."
		limits = []Gap{gap(pullGap(event.Detail.Reason), event)}
	} else {
		summary += "; no pull failure event is available, so the registry's answer is unknown."
		limits = []Gap{d.eventGap(cv.pod)}
	}
	if cv.spec != nil {
		support = append(support, *cv.spec)
	}
	i := d.find(tierMechanism, Finding{Code: FindingImagePull, Basis: BasisDirect, Strength: weakest(support...),
		Target: cv.target, Support: ids(support...), Summary: summary, Limits: limits})
	d.pullCheck(cv, image, event, evented, i)
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmImagePulled, Target: cv.target,
		Summary: "Container " + cv.name + " leaves " + w.Detail.Reason + " and the kubelet reports the image pulled."}, i)
}

func (d *diagnosis) invalidImage(cv *containerView) {
	w := *cv.waiting
	support := []Observation{w}
	image := "its image reference"
	if cv.spec != nil && cv.spec.Detail.Image != "" {
		support, image = append(support, *cv.spec), "image reference "+cv.spec.Detail.Image
	}
	i := d.find(tierMechanism, Finding{Code: FindingImageInvalid, Basis: BasisDirect, Strength: weakest(support...),
		Target: cv.target, Support: ids(support...), Limits: []Gap{gap(GapConfigUnknown)},
		Summary: "Kubernetes reports InvalidImageName for container " + cv.name + ": " + image + " cannot be parsed."})
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionVerifyImageReference, Target: cv.target, Support: ids(w),
		Summary: "Compare " + image + " of container " + cv.name + " with the intended repository, tag or digest in the release manifest."}, i)
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmImagePulled, Target: cv.target,
		Summary: "Container " + cv.name + " leaves InvalidImageName and the kubelet reports the image pulled."}, i)
}

func pullPhrase(o Observation) string {
	host := "its registry"
	if o.Detail.Host != "" {
		host = "registry " + o.Detail.Host
	}
	switch o.Detail.Reason {
	case PullAuthRejected:
		return "rejected by " + host + " for authentication or authorization"
	case PullNotFound:
		return "reported by " + host + " as not found (repository, tag or digest)"
	case PullDenied:
		return "denied by " + host + ", which reports that the repository does not exist or requires authorization"
	case PullDNS:
		return "a DNS failure resolving " + host
	case PullConnectivity:
		return "a network failure reaching " + host
	case PullTLS:
		return "a TLS certificate failure with " + host
	case PullRateLimited:
		return "rate limited by " + host
	}
	return "an error that is not classified"
}

func pullGap(reason string) GapCode {
	switch reason {
	case PullAuthRejected, PullNotFound, PullDenied, PullRateLimited:
		return GapConfigUnknown
	case PullDNS, PullConnectivity, PullTLS:
		return GapCauseUnverified
	}
	return GapUnsupported
}

// eventGap is why event evidence is missing: a failed lookup names its
// cause, otherwise Kubernetes holds no matching event.
func (d *diagnosis) eventGap(p *podView) Gap {
	if p.eventsFailed != nil {
		return gap(lookupGap(*p.eventsFailed), *p.eventsFailed)
	}
	return gap(GapEventsUnknown)
}

func (d *diagnosis) pullCheck(cv *containerView, image string, event Observation, evented bool, i int) {
	ref := "image " + image
	if image == "" {
		ref = "the image"
	}
	host := "the registry"
	if evented && event.Detail.Host != "" {
		host = "registry " + event.Detail.Host
	}
	a := Recommendation{Kind: ActionNextCheck, Target: cv.target}
	if evented {
		a.Support = ids(event)
	}
	switch reason := event.Detail.Reason; {
	case !evented || reason == PullOther || reason == "":
		a.Code = ActionInspectPullError
		a.Command = describeCommand(cv.pod)
		a.Summary = "Read the latest pull failure event for container " + cv.name + " in the pod's events" +
			" to identify the registry's error before changing the image or credentials."
	case reason == PullAuthRejected || reason == PullDenied:
		a.Code = ActionVerifyRegistryAccess
		a.Summary = "Verify that " + host + " grants the pod pull access to " + ref + ": " + d.pullSecrets(cv.pod, &a) +
			" Do not read or copy secret contents."
		if reason == PullDenied {
			a.Summary += " Also confirm that the repository exists."
		}
	case reason == PullNotFound:
		a.Code = ActionVerifyImageReference
		a.Summary = "Verify that the repository, tag or digest of " + ref + " exists in " + host + "."
		d.act(a, i)
		d.act(Recommendation{Kind: ActionRemediation, Code: ActionCorrectImageReference, Target: cv.target,
			Support: ids(event), Summary: "Point container " + cv.name + " at a repository, tag or digest that exists in " +
				host + ", or publish " + ref + " there."}, i)
		return
	case reason == PullDNS:
		a.Code = ActionVerifyRegistryDNS
		a.Summary = "Verify that the cluster's nodes can resolve " + host + " and that the registry name in " + ref + " is correct."
	case reason == PullConnectivity:
		a.Code = ActionVerifyRegistryNetwork
		a.Summary = "Verify that the cluster's nodes can reach " + host + " through any proxy or firewall."
	case reason == PullTLS:
		a.Code = ActionVerifyRegistryTLS
		a.Summary = "Verify that the container runtime on the nodes trusts the certificate presented by " + host + "."
	case reason == PullRateLimited:
		a.Code = ActionCheckRegistryLimit
		a.Summary = "Check the pull rate limits of " + host + " for the credentials or addresses the nodes pull with."
	}
	d.act(a, i)
}

// pullSecrets names the pod's imagePullSecrets and cites them.
func (d *diagnosis) pullSecrets(p *podView, a *Recommendation) string {
	var names []string
	for _, o := range p.pullSecrets {
		if o.Detail.Resource.Name != "" {
			names = append(names, o.Detail.Resource.Name)
			a.Support = append(a.Support, o.ID)
		}
	}
	if len(names) == 0 {
		return "the pod references no imagePullSecrets, so check whether the registry requires credentials and how the nodes or service account supply them."
	}
	return "check that the referenced imagePullSecrets " + strings.Join(names, ", ") + " exist in the namespace and hold credentials the registry accepts."
}
