package investigation

import "slices"

// Probe findings and actions.
const (
	FindingLivenessFailing  FindingCode = "liveness_probe_failing"
	FindingReadinessFailing FindingCode = "readiness_probe_failing"
	FindingStartupFailing   FindingCode = "startup_probe_failing"
	FindingProbeEarlier     FindingCode = "probe_failure_not_current"
	FindingProbeRestart     FindingCode = "probe_restart_attributed"

	ActionVerifyProbeEndpoint ActionCode = "verify_probe_endpoint"
	ActionCheckProbeAccess    ActionCode = "check_probe_endpoint_access"
	ActionCheckProbeHealth    ActionCode = "check_health_endpoint_response"
	ActionCheckProbeListener  ActionCode = "check_probe_listener"
	ActionCheckProbeLatency   ActionCode = "check_probe_latency"
	ActionInspectProbeOutput  ActionCode = "inspect_probe_output"
	ActionCompareProbeConfig  ActionCode = "compare_probe_configuration"
	ActionCheckProbeCurrent   ActionCode = "check_probe_current_run"
	ActionConfirmProbePassing ActionCode = "confirm_probe_passing"
)

// relation places a probe event relative to the container's runs.
type relation int

const (
	relUnknownTime relation = iota // the event reports no occurrence time
	relUnknownRun                  // the relevant run reports no start
	relCurrent                     // during the current run
	relLatest                      // during the run that ended at the latest restart
	relEarlier                     // before the relevant run
)

// relate binds an event to a run by time. The relevant run is the running
// one, else the last terminated one.
func (cv *containerView) relate(o Observation) (relation, *Observation) {
	if o.EvidenceAt.IsZero() {
		return relUnknownTime, nil
	}
	if run := cv.running(); run != nil {
		start := run.Target.Run.StartedAt
		switch prev := cv.previous; {
		case start.IsZero():
			return relUnknownRun, run
		case !o.EvidenceAt.Before(start):
			return relCurrent, run
		case prev != nil && !prev.Target.Run.StartedAt.IsZero() && !o.EvidenceAt.Before(prev.Target.Run.StartedAt):
			return relLatest, prev
		}
		return relEarlier, run
	}
	last := cv.lastRun()
	switch {
	case last == nil || last.Target.Run.StartedAt.IsZero():
		return relUnknownRun, last
	case !o.EvidenceAt.Before(last.Target.Run.StartedAt):
		return relLatest, last
	}
	return relEarlier, last
}

// probe reports each container's latest failure of each probe kind. A
// readiness failure establishes unreadiness, never a restart. A liveness or
// startup failure is attributed a restart only by a kubelet Killing event for
// that probe within the run that ended; failures alone leave the restart
// cause unverified. An event before the relevant run is history and says
// nothing about the latest restart. Recommendations follow the observed
// response and the configured handler; no endpoint is ever proposed. A restart
// loop whose latest run has no event of its own may be attributed by its
// repeated pattern (probe_restart_pattern.go), as probable.
func (d *diagnosis) probe() error {
	for _, p := range d.view.pods {
		if len(p.unattributed) > 0 {
			d.gap(gap(GapUnattributed, p.unattributed...))
		}
		for _, cv := range p.containers {
			for _, kind := range []string{ProbeLiveness, ProbeStartup, ProbeReadiness} {
				switch pattern, repeated := cv.probeRestartPattern(kind); {
				case repeated && !cv.failingNow(kind):
					d.probeRestart(cv, pattern)
				case len(cv.failures[kind]) > 0:
					d.probeOf(cv, kind)
				}
			}
		}
	}
	return nil
}

// failingNow reports a failure of the probe during the current run, which is
// then what the probe finding is about.
func (cv *containerView) failingNow(kind string) bool {
	fail, ok := latestTimed(cv.failures[kind])
	if !ok {
		return false
	}
	rel, _ := cv.relate(fail)
	return rel == relCurrent
}

func (d *diagnosis) probeOf(cv *containerView, kind string) {
	fail, _ := latestTimed(cv.failures[kind])
	cfg, configured := cv.probes[kind]
	rel, ref := cv.relate(fail)
	bound := rel == relCurrent || (kind != ProbeReadiness && rel == relLatest)
	support := []Observation{fail}
	if configured {
		support = append(support, cfg)
	}
	handler := "configuration not observed"
	if configured {
		handler = probeEndpoint(cfg, true)
		if t := probeTiming(cfg.Detail.Probe); t != "" {
			handler += "; " + t
		}
	}
	what := "The " + kind + " probe of " + cv.lowerNoun() + " (" + handler
	what += ") " + responsePhrase(fail)
	if !bound || (kind == ProbeReadiness && cv.ready != nil) {
		i := d.probeNotCurrent(cv, kind, fail, ref, rel, what, support)
		if configured && fail.Status >= 400 && fail.Status < 500 {
			// The request the current configuration makes was rejected when it
			// was observed, so the endpoint check applies, conditionally.
			d.probeCheck(cv, kind, fail, cfg, configured, i)
		}
		return
	}
	f := Finding{Code: map[string]FindingCode{ProbeLiveness: FindingLivenessFailing,
		ProbeStartup: FindingStartupFailing, ProbeReadiness: FindingReadinessFailing}[kind],
		Basis: BasisDirect, Target: cv.target, Summary: what + occurrencePhrase(fail) + ".",
		Limits: []Gap{gap(responseGap(fail))}}
	if !configured {
		f.Limits = append(f.Limits, gap(GapConfigUnknown))
	}
	var attribution *Finding
	switch {
	case kind == ProbeReadiness && cv.unready != nil:
		support = append(support, *cv.unready)
		f.Summary += " Container " + cv.name + " is running but unready. A failed readiness probe normally prevents the pod from receiving Service traffic and does not trigger a container restart."
	case kind == ProbeReadiness:
		f.Summary += " A readiness failure marks the container unready; it does not restart it."
	case rel == relCurrent:
		f.Summary += " It is failing in the current run."
	default:
		if a, ok := cv.attribute(kind, fail, ref); ok {
			attribution = &a
			break
		}
		f.Summary += " No kubelet Killing event for this probe falls within the run that ended, so it is not established that the probe caused the latest restart."
		f.Limits = append(f.Limits, gap(GapCauseUnverified))
	}
	if o := cv.loggedRejection(kind, ref); o != nil {
		support = append(support, *o)
		f.Summary += loggedSentence(*o)
	}
	f.Support, f.Strength = ids(support...), weakest(support...)
	i := d.find(tierMechanism, f)
	cited := []int{i}
	if attribution != nil {
		cited = append(cited, d.find(tierMechanism, *attribution))
	}
	if !configured {
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCompareProbeConfig, Target: cv.target,
			Support: ids(fail), Summary: "Compare the " + kind + " probe the kubelet reports failing with " +
				cv.lowerNoun() + "'s current specification; its configuration was not observed."}, i)
	}
	d.probeCheck(cv, kind, fail, cfg, configured, i)
	d.confirmProbe(cv, kind, cited...)
}

// confirmProbe adds the check that the probe passes again.
func (d *diagnosis) confirmProbe(cv *containerView, kind string, cited ...int) {
	verify := "No new " + kind + " probe failures or Killing events appear for container " + cv.name +
		", and its restart count stops increasing."
	if kind == ProbeReadiness {
		verify = "Container " + cv.name + " becomes Ready and no new readiness probe failures appear for it."
	}
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmProbePassing, Target: cv.target,
		Summary: verify}, cited...)
}

// attribute concludes a probe restart from a Killing event for the probe
// within the run that ended. An OOMKilled ending of the same run contradicts
// it and is disclosed.
func (cv *containerView) attribute(kind string, fail Observation, run *Observation) (Finding, bool) {
	if run == nil || run.Target.Recency != RecencyPrevious {
		return Finding{}, false
	}
	kill, ok := cv.probeKill(run, kind)
	if !ok {
		return Finding{}, false
	}
	f := Finding{Code: FindingProbeRestart, Basis: BasisInferred, Strength: weakest(kill, *run, fail),
		Target: cv.target, Support: ids(kill, *run, fail),
		Summary: "The kubelet restarted container " + cv.name + " because its " + kind + " probe failed: a Killing event at " +
			timeText(kill.EvidenceAt) + " reports the failed probe during the previous run, which ended with " +
			exitPhrase(run.Detail) + atPhrase(run.EvidenceAt) + "."}
	if run.Detail.Reason == "OOMKilled" {
		f.Limits = []Gap{gap(GapConflict, kill, *run)}
		f.Summary += " Kubernetes also reports that run as OOMKilled, so the two accounts conflict."
	}
	return f, true
}

// probeNotCurrent keeps a failure that is not bound to the relevant run as
// history, or as unplaced when its time or the run's start is unknown, and
// returns its finding.
func (d *diagnosis) probeNotCurrent(cv *containerView, kind string, fail Observation, ref *Observation,
	rel relation, what string, support []Observation) int {
	f := Finding{Code: FindingProbeEarlier, Basis: BasisDirect, Strength: weakest(support...),
		Target: cv.target, Support: ids(support...)}
	t := tierHistorical
	switch {
	case rel == relUnknownTime:
		t, f.Limits = tierSupporting, []Gap{gap(GapUnknownTime, fail)}
		f.Summary = what + "; the event reports no occurrence time, so it cannot be placed relative to the latest run."
	case rel == relUnknownRun:
		t, f.Limits = tierSupporting, []Gap{gap(GapUnknownRun, fail)}
		f.Summary = what + occurrencePhrase(fail) + "; Kubernetes reports no start for the run, so the failure cannot be placed in it."
	case kind == ProbeReadiness && cv.ready != nil && rel == relCurrent:
		f.Support = append(f.Support, cv.ready.ID)
		f.Limits = []Gap{gap(GapRecovered, fail, *cv.ready)}
		f.Summary = what + occurrencePhrase(fail) + "; container " + cv.name + " now reports Ready."
	default:
		start := ref.Target.Run.StartedAt
		if run := cv.running(); run != nil {
			start = run.Target.Run.StartedAt
		}
		f.Limits = []Gap{gap(GapBeforeCandidate, fail)}
		f.Summary = "Earlier: " + lowerFirst(what) + occurrencePhrase(fail) + ", before the latest run started at " +
			timeText(start) + "; it is not evidence about the latest restart or the latest run."
	}
	i := d.find(t, f)
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckProbeCurrent, Target: cv.target, Support: ids(fail),
		Command: describeCommand(cv.pod),
		Summary: "Check whether the " + kind + " probe of " + cv.lowerNoun() +
			" still fails (new Unhealthy events for the pod) before acting on this earlier failure."}, i)
	return i
}

// probeCheck proposes the check the observed response supports. For a
// failure that is not current (finding i is FindingProbeEarlier) the 4xx
// checks are conditional on the probe still failing and speak of the response
// in the past, carrying the finding's limits.
func (d *diagnosis) probeCheck(cv *containerView, kind string, fail, cfg Observation, configured bool, i int) {
	endpoint := probeEndpoint(cfg, configured)
	status := itoa(fail.Status)
	a := Recommendation{Kind: ActionNextCheck, Target: cv.target, Support: ids(fail)}
	received, condition := "receives HTTP "+status, ""
	if earlier := d.findings[i].Finding; earlier.Code == FindingProbeEarlier {
		received = "received HTTP " + status + " when the earlier failure was reported"
		condition = "If the " + kind + " probe of " + cv.lowerNoun() + " still fails, "
		a.Limits = slices.Clone(earlier.Limits)
	}
	switch s := fail.Status; {
	case s == 401 || s == 403:
		a.Code = ActionCheckProbeAccess
		a.Summary = condition + lowerFirstIf(condition, "Check whether ") + endpoint +
			" requires authentication or restricts access: the kubelet sends only the probe's configured headers and " + received + "."
	case s >= 400 && s < 500:
		a.Code = ActionVerifyProbeEndpoint
		a.Summary = condition + lowerFirstIf(condition, "Verify which health endpoint the application in container ") + cv.name +
			" serves: the " + kind + " probe requests " + endpoint + " and " + received +
			". Use an endpoint the application documents rather than a guessed path."
	case s >= 500:
		a.Code = ActionCheckProbeHealth
		a.Command = logCommand(cv, cv.running() == nil)
		a.Summary = "Investigate why " + endpoint + " returns HTTP " + status + " in container " + cv.name +
			": check the application's initialization and the dependencies it reports through this endpoint in the logs of the same run."
	case fail.Detail.Reason == ProbeRefused:
		a.Code = ActionCheckProbeListener
		a.Summary = "Check that container " + cv.name + " listens on the probed port on the pod's address, not only on localhost, by the time the probe starts"
		if delay := cfg.Detail.Probe.InitialDelay; configured {
			a.Summary += " (initial delay " + itoa(delay) + "s)"
		}
		a.Summary += "; the probe " + endpoint + " was refused a connection."
	case fail.Detail.Reason == ProbeTimeout:
		a.Code = ActionCheckProbeLatency
		a.Summary = "Measure how long " + endpoint + " takes to respond in container " + cv.name + " during startup and steady state"
		if t := cfg.Detail.Probe.Timeout; t > 0 {
			a.Summary += ", against the probe timeout of " + itoa(t) + "s"
		}
		a.Summary += ", before changing probe thresholds."
	default:
		a.Code = ActionInspectProbeOutput
		a.Command = describeCommand(cv.pod)
		a.Summary = "Read the " + kind + " probe failure message for container " + cv.name +
			" in the pod's events; its output is not classified."
	}
	d.act(a, i)
}

func responsePhrase(o Observation) string {
	switch {
	case o.Status != 0:
		return "returned HTTP " + itoa(o.Status)
	case o.Detail.Reason == ProbeRefused:
		return "was refused a connection"
	case o.Detail.Reason == ProbeTimeout:
		return "timed out"
	}
	return "failed with an unclassified output"
}

// responseGap is what a failure leaves unknown: the intended endpoint for a
// rejected request, why the application answered as it did otherwise.
func responseGap(o Observation) GapCode {
	switch {
	case o.Status >= 400 && o.Status < 500:
		return GapConfigUnknown
	case o.Status != 0, o.Detail.Reason == ProbeRefused, o.Detail.Reason == ProbeTimeout:
		return GapCauseUnverified
	}
	return GapUnsupported
}

func occurrencePhrase(o Observation) string {
	switch n := o.Detail.Count; {
	case n > 1:
		return "; the kubelet reported it " + countText(n) + " times, last at " + timeText(o.EvidenceAt)
	case o.EvidenceAt.IsZero():
		return ""
	}
	return "; last reported at " + timeText(o.EvidenceAt)
}

func lowerFirst(s string) string {
	if s == "" || s[0] < 'A' || s[0] > 'Z' {
		return s
	}
	return string(s[0]+'a'-'A') + s[1:]
}

// lowerFirstIf lower-cases s's first letter when it continues a condition.
func lowerFirstIf(condition, s string) string {
	if condition == "" {
		return s
	}
	return lowerFirst(s)
}
