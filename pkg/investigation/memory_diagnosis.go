package investigation

import "strings"

// Memory findings and actions.
const (
	FindingOOMKilled          FindingCode = "container_oom_killed"
	FindingSigkill            FindingCode = "container_sigkill_without_oom"
	FindingNodeMemoryPressure FindingCode = "node_memory_pressure"
	FindingEvicted            FindingCode = "pod_evicted"

	ActionReviewMemoryUsage ActionCode = "review_memory_usage"
	ActionCheckKillSource   ActionCode = "check_kill_source"
	ActionCheckNodeMemory   ActionCode = "check_node_memory"
	ActionConfirmNoOOM      ActionCode = "confirm_no_oom"
	ActionConfirmNoEviction ActionCode = "confirm_no_eviction"
)

// memory reports OOMKilled terminations, exit code 137 without OOMKilled,
// node memory pressure and eviction. OOMKilled establishes that the kernel
// killed the run for memory; it does not establish that the limit is too
// low, because usage is never in the evidence. Exit code 137 alone
// establishes SIGKILL, not memory exhaustion. Node pressure supports a
// memory finding and never stands alone. Nothing here proposes a numeric
// limit or an increase.
func (d *diagnosis) memory() error {
	for _, p := range d.view.pods {
		var memoryFindings []int
		for _, cv := range p.containers {
			if run := cv.lastRun(); run != nil && memoryTermination(run.Detail) {
				memoryFindings = append(memoryFindings, d.memoryTerminated(cv, *run))
			}
		}
		if p.evicted != nil {
			memoryFindings = append(memoryFindings, d.evicted(p))
		}
		if len(memoryFindings) > 0 {
			d.pressure(p, memoryFindings)
		}
	}
	return nil
}

func (d *diagnosis) memoryTerminated(cv *containerView, run Observation) int {
	subject := cv.noun() + "'s " + runPhrase(run)
	t := cv.runTier()
	if run.Detail.Reason != "OOMKilled" {
		kill, killed := cv.probeKill(&run, "")
		f := Finding{Code: FindingSigkill, Basis: BasisDirect, Target: cv.target,
			Summary: subject + " ended with " + exitPhrase(run.Detail) + atPhrase(run.EvidenceAt) +
				", which conventionally means SIGKILL; Kubernetes did not report OOMKilled, so memory exhaustion is not established.",
			Limits: []Gap{gap(GapCauseUnverified)}}
		support := []Observation{run}
		if killed {
			support, f.Limits, t = append(support, kill), nil, max(t, tierSupporting)
			f.Summary += " A kubelet Killing event for a failed " + kill.Detail.Probe.Kind + " probe falls within this run."
		}
		if p, ok := cv.restartedByProbe(); ok {
			killed, t = true, max(t, tierSupporting)
			f.Summary += patternPhrase(p)
		}
		f.Support, f.Strength = ids(support...), weakest(support...)
		i := d.find(t, f)
		if !killed {
			d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckKillSource, Target: run.Target, Support: ids(run),
				Command: describeCommand(cv.pod),
				Summary: "Check the pod's events" + strings.Replace(atPhrase(run.EvidenceAt), " at ", " around ", 1) + " for what stopped " + cv.lowerNoun() +
					": Killing events from failed liveness or startup probes, eviction, preemption or deletion."}, i)
		}
		if t != tierHistorical {
			d.confirmStable(cv, i)
		}
		return i
	}

	support := []Observation{run}
	summary := subject + " was terminated with " + exitPhrase(run.Detail) + atPhrase(run.EvidenceAt) + "."
	limit := ""
	switch spec := cv.spec; {
	case spec == nil:
		summary += " Its memory configuration was not observed."
	case spec.Detail.Resources.MemoryLimit == "":
		support = append(support, *spec)
		summary += " It sets no container memory limit (request " + quantityOr(spec.Detail.Resources.MemoryRequest, "not set") +
			"), so the kill does not show that a container limit was reached."
	default:
		support = append(support, *spec)
		limit = spec.Detail.Resources.MemoryLimit
		summary += " Its memory limit is " + limit + " and its request " +
			quantityOr(spec.Detail.Resources.MemoryRequest, "is not set") + "."
	}
	if n, ok := cv.restarts(); ok && n > 1 {
		summary += " Kubernetes reports only how the last of its " + countText(n+1) + " runs ended."
	}
	i := d.find(t, Finding{Code: FindingOOMKilled, Basis: BasisDirect, Strength: weakest(support...),
		Target: cv.target, Support: ids(support...), Summary: summary,
		Limits: []Gap{gap(GapUsageUnknown), gap(GapCauseUnverified)}})
	review := "Review " + cv.lowerNoun() + "'s historical peak memory use and the application's memory behavior, such as steady growth or load-dependent spikes,"
	if limit != "" {
		review += " against its memory limit of " + limit + " before changing resources."
	} else {
		review += " and the memory available on its node, before setting or changing resources."
	}
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionReviewMemoryUsage, Target: cv.target,
		Support: ids(support...), Limits: []Gap{gap(GapUsageUnknown)}, Summary: review}, i)
	if t != tierHistorical {
		d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmNoOOM, Target: cv.target,
			Summary: cv.noun() + "'s next runs end without OOMKilled and its restart count stops increasing."}, i)
	}
	return i
}

func (d *diagnosis) evicted(p *podView) int {
	e := *p.evicted
	summary := podNoun(p) + " was evicted by the kubelet"
	limits := []Gap{gap(GapCauseUnverified)}
	switch e.Detail.Reason {
	case "memory":
		summary += " because its node was low on memory."
	case "":
		summary += "; the eviction does not name the resource that was low."
		limits = append(limits, gap(GapUnsupported, e))
	default:
		summary += " because its node was low on " + e.Detail.Reason + "."
	}
	i := d.find(tierMechanism, Finding{Code: FindingEvicted, Basis: BasisDirect, Strength: weakest(e),
		Target: p.target, Support: ids(e), Summary: summary, Limits: limits})
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckNodeMemory, Target: p.target, Support: ids(e),
		Summary: "Check the resource use of the pod's node and which pods consumed it when the kubelet evicted " +
			podNoun(p) + "; compare the pods' requests with their actual use."}, i)
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmNoEviction, Target: p.target,
		Summary: "A replacement pod runs without eviction and its node reports no resource pressure."}, i)
	return i
}

// pressure adds node memory pressure as support for the pod's memory
// findings; it never stands alone.
func (d *diagnosis) pressure(p *podView, cited []int) {
	for _, o := range p.pressure {
		if o.Detail.Reason != "MemoryPressure" {
			continue
		}
		i := d.find(tierSupporting, Finding{Code: FindingNodeMemoryPressure, Basis: BasisDirect,
			Strength: weakest(o), Target: p.target, Support: ids(o),
			Summary: "The node running " + podNoun(p) + " reports MemoryPressure, so the kubelet may reclaim memory by evicting pods."})
		if p.evicted == nil { // an eviction already proposes the node check
			d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckNodeMemory, Target: p.target, Support: ids(o),
				Summary: "Check memory use on the node running " + podNoun(p) + " and which pods consume it."},
				append([]int{i}, cited...)...)
		}
		return
	}
}
