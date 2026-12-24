package investigation

import (
	"slices"
	"strings"
)

// Scheduling and storage findings and actions.
const (
	FindingUnschedulable FindingCode = "pod_unschedulable"
	FindingVolumeMount   FindingCode = "volume_mount_failed"
	FindingVolumeAttach  FindingCode = "volume_attach_failed"

	ActionCompareRequests       ActionCode = "compare_requests_with_capacity"
	ActionCheckPodCapacity      ActionCode = "check_node_pod_capacity"
	ActionCheckTolerations      ActionCode = "check_taints_tolerations"
	ActionCheckNodeSelection    ActionCode = "check_node_selection"
	ActionCheckPodAffinity      ActionCode = "check_pod_affinity"
	ActionCheckCordon           ActionCode = "check_node_cordon"
	ActionCheckClaimBinding     ActionCode = "check_claim_binding"
	ActionCheckVolumeTopology   ActionCode = "check_volume_topology"
	ActionInspectSchedulerEvent ActionCode = "inspect_scheduler_event"
	ActionInspectVolumeEvents   ActionCode = "inspect_volume_events"
	ActionConfirmVolumeMounted  ActionCode = "confirm_volume_mounted"
)

// scheduling reports an unscheduled pod by the blockers of its latest
// FailedScheduling event, and a scheduled pod whose volumes cannot be
// mounted or attached. Claim existence is DiagnoseVolume's: only a not-found
// lookup establishes a missing claim, and its result is adopted whole. A
// scheduler event is never re-evaluated against node state.
func (d *diagnosis) scheduling() error {
	vol, volumed, err := DiagnoseVolume(d.c)
	if err != nil {
		return err
	}
	if volumed {
		d.adopt(vol)
	}
	for _, p := range d.view.pods {
		switch {
		case p.unscheduled != nil || (len(p.scheduling) > 0 && !p.started()):
			d.unschedulable(p, volumed)
		case len(p.volumes) > 0 && p.creating():
			d.volumeFailure(p)
		}
	}
	return nil
}

// adopt adds another rule's validated result as mechanism findings.
func (d *diagnosis) adopt(r Result) {
	index := map[string]int{}
	for _, f := range r.Findings {
		index[f.ID] = d.find(tierMechanism, f)
	}
	for _, a := range r.Recommendations {
		var cited []int
		for _, id := range a.Findings {
			cited = append(cited, index[id])
		}
		d.act(a, cited...)
	}
	for _, g := range r.Gaps {
		d.gap(g)
	}
}

// started reports a container state other than waiting to be created.
func (p *podView) started() bool {
	for _, cv := range p.containers {
		if cv.running() != nil || cv.lastRun() != nil {
			return true
		}
	}
	return false
}

// creating reports a pod whose containers have not been created yet.
func (p *podView) creating() bool {
	for _, cv := range p.containers {
		if cv.waitingFor("ContainerCreating") {
			return true
		}
	}
	return !p.started()
}

func claimBlocker(reason string) bool {
	return reason == BlockerUnboundClaim || reason == BlockerClaimNotFound
}

func (d *diagnosis) unschedulable(p *podView, volumed bool) {
	event, evented := latestTimed(p.scheduling)
	var support []Observation
	if p.unscheduled != nil {
		support = append(support, *p.unscheduled)
	}
	if evented {
		support = append(support, event)
	}
	var blockers []Observation
	for _, b := range p.blockers {
		dup := func(x Observation) bool {
			return x.Detail.Reason == b.Detail.Reason && x.Detail.Key == b.Detail.Key &&
				x.Detail.Resource == b.Detail.Resource
		}
		if (volumed && claimBlocker(b.Detail.Reason)) || slices.ContainsFunc(blockers, dup) {
			continue
		}
		blockers = append(blockers, b)
	}
	if volumed && len(blockers) == 0 {
		return // the volume diagnosis explains the claim blocker
	}
	summary := podNoun(p) + " is unscheduled"
	var limits []Gap
	switch {
	case len(blockers) > 0:
		var parts []string
		for _, b := range blockers {
			parts = append(parts, blockerPhrase(b, d.c.Target.Namespace))
			switch b.Detail.Reason {
			case BlockerOther:
				limits = append(limits, gap(GapUnsupported, b))
			case BlockerClaimNotFound:
				// As for DiagnoseVolume: the intended claim and its owner
				// are not in the evidence.
				limits = append(limits, gap(GapConfigUnknown, b))
			}
		}
		summary += "; the latest FailedScheduling event" + atPhrase(event.EvidenceAt) + " reports " + strings.Join(parts, ", ") + "."
	case evented:
		summary += "; the latest FailedScheduling event" + atPhrase(event.EvidenceAt) + " reports no blocker that could be classified."
		limits = []Gap{gap(GapUnsupported, event)}
	default:
		summary += "; no FailedScheduling event states why."
		limits = []Gap{gap(GapSchedulerReason)}
		if p.eventsFailed != nil {
			limits = append(limits, d.eventGap(p))
		}
	}
	all := append(support, blockers...)
	i := d.find(tierMechanism, Finding{Code: FindingUnschedulable, Basis: BasisDirect, Strength: weakest(all...),
		Target: p.target, Support: ids(all...), Summary: summary, Limits: limits})
	d.blockerChecks(p, blockers, i)
	if len(blockers) == 0 || slices.ContainsFunc(blockers, func(b Observation) bool { return b.Detail.Reason == BlockerOther }) {
		a := Recommendation{Kind: ActionNextCheck, Code: ActionInspectSchedulerEvent, Target: p.target, Command: describeCommand(p),
			Summary: "Read the latest FailedScheduling event for " + lowerFirst(podNoun(p)) + " for the scheduler's reasons."}
		if evented {
			a.Support = ids(event)
		}
		d.act(a, i)
	}
	if !volumed {
		d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmPodScheduled, Target: p.target,
			Summary: podNoun(p) + " reports PodScheduled=True and its containers start."}, i)
	}
}

func blockerPhrase(b Observation, namespace string) string {
	nodes := ""
	if n := b.Detail.Count; n > 0 {
		nodes = " on " + plural(n, "node", "nodes")
	}
	switch b.Detail.Reason {
	case BlockerCPU:
		return "insufficient cpu" + nodes
	case BlockerMemory:
		return "insufficient memory" + nodes
	case BlockerResource:
		return "insufficient " + b.Detail.Key + nodes
	case BlockerPods:
		return "too many pods" + nodes
	case BlockerTaint:
		return "untolerated taint " + b.Detail.Key + nodes
	case BlockerNodeSelection:
		return "no match for its node affinity or selector" + nodes
	case BlockerPodAffinity:
		return "no match for its pod affinity or anti-affinity rules" + nodes
	case BlockerUnschedulable:
		return "unschedulable (cordoned) nodes" + strings.Replace(nodes, " on ", ": ", 1)
	case BlockerUnboundClaim:
		return "unbound immediate PersistentVolumeClaims"
	case BlockerClaimNotFound:
		return "PersistentVolumeClaim " + b.Detail.Resource.Name + " not found in namespace " + namespace
	case BlockerVolumeTopology:
		return "a volume node affinity conflict" + nodes
	}
	return "an unclassified blocker" + nodes
}

// blockerChecks proposes one check per kind of blocker, in blocker order.
func (d *diagnosis) blockerChecks(p *podView, blockers []Observation, i int) {
	pod := lowerFirst(podNoun(p))
	byCode := map[ActionCode]*Recommendation{}
	var order []ActionCode
	var resources, taints []string
	for _, b := range blockers {
		code, summary := ActionCode(""), ""
		switch b.Detail.Reason {
		case BlockerCPU, BlockerMemory, BlockerResource:
			name := map[string]string{BlockerCPU: "cpu", BlockerMemory: "memory"}[b.Detail.Reason]
			if name == "" {
				name = b.Detail.Key
			}
			resources = append(resources, name)
			code = ActionCompareRequests
		case BlockerPods:
			code, summary = ActionCheckPodCapacity, "Check the number of pods on the nodes "+pod+" may use against each node's pod capacity."
		case BlockerTaint:
			taints = append(taints, b.Detail.Key)
			code = ActionCheckTolerations
		case BlockerNodeSelection:
			code, summary = ActionCheckNodeSelection, "Compare "+pod+"'s nodeSelector and required node affinity with the labels of the nodes it is meant to run on."
		case BlockerPodAffinity:
			code, summary = ActionCheckPodAffinity, "Compare "+pod+"'s pod affinity and anti-affinity rules with the pods running on the candidate nodes."
		case BlockerUnschedulable:
			code, summary = ActionCheckCordon, "Check whether the unschedulable nodes were cordoned intentionally and whether other nodes can take "+pod+"."
		case BlockerUnboundClaim:
			code, summary = ActionCheckClaimBinding, "Check the binding of the claims "+pod+" references: their phase, storage class and provisioning events."
		case BlockerClaimNotFound:
			code, summary = ActionVerifyClaimExists, "Ask an operator with existing read access to verify whether claim "+b.Detail.Resource.Name+
				" exists in namespace "+d.c.Target.Namespace+"; the scheduler reported it not found."
		case BlockerVolumeTopology:
			code, summary = ActionCheckVolumeTopology, "Compare the node affinity of the PersistentVolumes bound to "+pod+"'s claims with the nodes it may use."
		default:
			continue
		}
		if r, ok := byCode[code]; ok {
			r.Support = append(r.Support, b.ID)
			continue
		}
		byCode[code] = &Recommendation{Kind: ActionNextCheck, Code: code, Target: p.target, Support: []string{b.ID}, Summary: summary}
		switch code {
		case ActionCheckClaimBinding:
			byCode[code].Command = Command{Verb: VerbDescribe, Kind: "pvc", Namespace: p.target.Namespace}
		case ActionVerifyClaimExists:
			byCode[code].Command = claimCommand(p.target, b.Detail.Resource.Name)
		}
		order = append(order, code)
	}
	if r, ok := byCode[ActionCompareRequests]; ok {
		r.Summary = "Compare " + pod + "'s requests (" + d.requests(p, r) + ") with the allocatable " + strings.Join(resources, " and ") +
			" not yet requested on the nodes it may use, where the scheduler found too little."
	}
	if r, ok := byCode[ActionCheckTolerations]; ok {
		r.Summary = "Check whether " + pod + " is meant to run on nodes with taint " + strings.Join(taints, ", ") +
			": if so it needs a matching toleration; otherwise it needs nodes without that taint."
	}
	for _, code := range order {
		d.act(*byCode[code], i)
	}
}

// requests lists the containers' configured requests and cites their specs.
func (d *diagnosis) requests(p *podView, r *Recommendation) string {
	var parts []string
	for _, cv := range p.containers {
		if cv.spec == nil {
			continue
		}
		q := cv.spec.Detail.Resources
		parts = append(parts, cv.name+": cpu "+quantityOr(q.CPURequest, "not set")+", memory "+quantityOr(q.MemoryRequest, "not set"))
		r.Support = append(r.Support, cv.spec.ID)
	}
	if len(parts) == 0 {
		return "not observed"
	}
	return strings.Join(parts, "; ")
}

func (d *diagnosis) volumeFailure(p *podView) {
	for _, reason := range []string{"FailedAttachVolume", "FailedMount"} {
		var events []Observation
		for _, o := range p.volumes {
			if o.Detail.Reason == reason {
				events = append(events, o)
			}
		}
		event, ok := latestTimed(events)
		if !ok {
			continue
		}
		code, operation := FindingVolumeMount, "mount"
		if reason == "FailedAttachVolume" {
			code, operation = FindingVolumeAttach, "attach"
		}
		support := []Observation{event}
		summary := "Kubernetes reports " + reason + " for " + lowerFirst(podNoun(p)) + occurrencePhrase(event) +
			"; its containers have not been created."
		var bound []string
		for _, c := range p.claims {
			if c.Code == CodeClaimFound && c.Detail.Reason == "Bound" {
				support, bound = append(support, c), append(bound, c.Detail.Resource.Name)
			}
		}
		if len(bound) > 0 {
			summary += " Claim " + strings.Join(bound, ", ") + " is Bound, so the failure is in the volume " + operation + ", not in claim binding."
		}
		i := d.find(tierMechanism, Finding{Code: code, Basis: BasisDirect, Strength: weakest(support...),
			Target: p.target, Support: ids(support...), Summary: summary, Limits: []Gap{gap(GapCauseUnverified)}})
		check := "Read the " + reason + " events for " + lowerFirst(podNoun(p)) + " for the storage driver's error"
		if len(bound) > 0 {
			check += ", and the PersistentVolume bound to claim " + strings.Join(bound, ", ")
		}
		check += "."
		if named := messageCheck(event.Detail.Message, lowerFirst(podNoun(p)), d.c.Target.Namespace, ""); named != "" {
			check = named
		}
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectVolumeEvents, Target: p.target,
			Support: ids(event), Command: describeCommand(p), Summary: check}, i)
		d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmVolumeMounted, Target: p.target,
			Summary: podNoun(p) + "'s containers leave ContainerCreating and no new " + reason + " events appear."}, i)
	}
}
