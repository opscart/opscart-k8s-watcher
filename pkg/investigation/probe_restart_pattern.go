package investigation

import "time"

// Evidence of a probe restart that no Killing event places in the latest run.
const (
	// CodeProbeRequestLogged: the container's own log records requests to the
	// configured path of the probe in Detail.Probe.Kind. Detail.Path is that
	// configured path, Status the logged response (zero when the record states
	// a rejection without one) and Detail.Count the requests logged. It is
	// evidence about the probe, never a failure of the application.
	CodeProbeRequestLogged Code = "probe_request_logged"

	// GapRestartEventMissing: no Killing event for the probe falls within the
	// run that ended, so the restart is attributed from a repeated pattern.
	GapRestartEventMissing GapCode = "restart_event_not_in_run"
)

// minPatternEvents is how many occurrences make a pattern: restarts, and the
// Killing or failure events that stand for them.
const minPatternEvents = 2

// restartPattern is the evidence that a container's repeated restarts come
// from one failing liveness or startup probe.
type restartPattern struct {
	kind   string
	cfg    Observation
	run    Observation  // the run that ended last
	fail   *Observation // the latest failure event retained
	kill   *Observation // the latest Killing event retained
	kills  int
	logged *Observation // the probe's request in that run's own log
}

// probeRestartPattern attributes an ongoing restart loop to a failing probe when no
// Killing event falls inside the latest run. The kubelet limits how often it
// updates repeated events and Kubernetes expires them, so in a long loop the
// latest run's own event is usually absent.
//
// Kubernetes does not allow a running pod's probes to change. Every event
// bound to this pod UID, however old, was therefore produced by the probe
// configuration the pod has now; that is what lets an earlier event explain a
// later run.
//
// The pattern holds only when the container restarted at least twice, the run
// ended as a container the kubelet stops does (exit code 0, 137 or 143, and
// not OOMKilled) after lasting long enough for the probe to fail as often as
// its threshold requires, and either the kubelet reported stopping it for this
// probe at least twice, or none of those events is retained and the failure
// threshold is 1, with which each failure stops the container. A higher
// threshold without Killing events shows failures that may never have reached it.
func (cv *containerView) probeRestartPattern(kind string) (restartPattern, bool) {
	run := cv.lastRun()
	cfg, configured := cv.probes[kind]
	n, known := cv.restarts()
	if kind == ProbeReadiness || run == nil || !configured || !known || n < minPatternEvents || !stoppedEnding(run.Detail) {
		return restartPattern{}, false
	}
	start, end := run.Target.Run.StartedAt, run.EvidenceAt
	if start.IsZero() || end.IsZero() || !reachesThreshold(cfg.Detail.Probe, end.Sub(start)) {
		return restartPattern{}, false
	}
	if _, killed := cv.probeKill(run, ""); killed {
		return restartPattern{}, false // the event itself says why this run ended
	}
	p := restartPattern{kind: kind, cfg: cfg, run: *run, logged: cv.loggedRejection(kind, run)}
	var kills []Observation
	for _, k := range cv.kills {
		if k.Detail.Probe.Kind == kind {
			kills = append(kills, k)
			p.kills += max(k.Detail.Count, 1)
		}
	}
	if k, ok := latestTimed(kills); ok {
		p.kill = &k
	}
	failures := 0
	for _, f := range cv.failures[kind] {
		failures += max(f.Detail.Count, 1)
	}
	if f, ok := latestTimed(cv.failures[kind]); ok {
		p.fail = &f
	}
	switch {
	case p.fail == nil && p.logged == nil:
		return restartPattern{}, false
	case p.kills >= minPatternEvents:
		return p, true
	case p.kills > 0 || cfg.Detail.Probe.Threshold != 1:
		return restartPattern{}, false
	}
	// With threshold 1 a rejected request in the latest run's own log is a
	// failure that stopped it, which stands in when no failure event remains.
	return p, failures >= minPatternEvents || p.fail == nil
}

// timestampSkew is what whole-second run timestamps can take off a run.
const timestampSkew = time.Second

// reachesThreshold reports that a run of length ran is long enough for the
// probe to fail threshold times in a row: the first probe follows the initial
// delay, each further one a period. An unknown threshold or period shows no
// such thing.
func reachesThreshold(p ProbeDetail, ran time.Duration) bool {
	if p.Threshold < 1 || p.Threshold > 1 && p.Period < 1 {
		return false
	}
	least := time.Duration(p.InitialDelay+(p.Threshold-1)*p.Period) * time.Second
	return ran >= least-timestampSkew
}

// stoppedEnding reports an ending the kubelet's stop produces: a process that
// exits 0 on SIGTERM, one that SIGTERM ends, or one killed after the grace period.
func stoppedEnding(d Detail) bool {
	return d.ExitCodeKnown && d.Reason != "OOMKilled" && (d.ExitCode == 0 || d.ExitCode == 137 || d.ExitCode == 143)
}

// restartedByProbe is the pattern of the liveness, else the startup probe.
func (cv *containerView) restartedByProbe() (restartPattern, bool) {
	for _, kind := range []string{ProbeLiveness, ProbeStartup} {
		if p, ok := cv.probeRestartPattern(kind); ok {
			return p, true
		}
	}
	return restartPattern{}, false
}

// loggedRejection is the probe's request that run's own log records as rejected.
func (cv *containerView) loggedRejection(kind string, run *Observation) *Observation {
	if run == nil || run.Target.Run.ContainerID == "" {
		return nil
	}
	for i, o := range cv.probeRequests {
		if o.Detail.Probe.Kind == kind && o.Target.Run.ContainerID == run.Target.Run.ContainerID && (o.Status == 0 || o.Status >= 400) {
			return &cv.probeRequests[i]
		}
	}
	return nil
}

// probeRestart reports a restart loop attributed by its pattern and proposes
// the check for the response the probe received.
func (d *diagnosis) probeRestart(cv *containerView, p restartPattern) {
	// The response, from the event when one is retained, else from the log.
	response := p.logged
	if p.fail != nil {
		response = p.fail
	}
	support := []Observation{p.cfg, *response}
	s := "The kubelet is probably restarting " + cv.lowerNoun() + " because its " + p.kind + " probe fails: " +
		probeEndpoint(p.cfg, true)
	if response.Status == 0 && response == p.logged {
		s += " is rejected"
	} else {
		s += " " + responsePhrase(*response)
	}
	if response == p.fail {
		s += occurrencePhrase(*response)
	}
	s += "."
	if p.logged != nil && p.logged != response {
		support = append(support, *p.logged)
	}
	if p.logged != nil {
		s += loggedSentence(*p.logged)
	}
	if p.kill != nil {
		support = append(support, *p.kill)
		s += " It reported stopping the container for this probe " + countText(p.kills) + " times."
	} else {
		s += " The failure threshold is 1, so each failure stops the container."
	}
	support = append(support, p.run)
	s += " The latest run ended with " + exitPhrase(p.run.Detail) + atPhrase(p.run.EvidenceAt) +
		"; no Killing event for it is retained."
	i := d.find(cv.runTier(), Finding{Code: FindingProbeRestart, Basis: BasisInferred, Certainty: CertaintyProbable,
		Strength: weakest(support...), Target: cv.target, Support: ids(support...), Summary: s,
		Limits: []Gap{gap(GapRestartEventMissing, p.run)}})
	d.probeCheck(cv, p.kind, *response, p.cfg, true, i)
	if check := &d.actions[len(d.actions)-1]; response.Status == 404 {
		check.Summary += " Then correct the probe's path, or add that endpoint to the application."
	}
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckProbeCurrent, Target: cv.target, Support: ids(p.run),
		Command: describeCommand(cv.pod), Summary: "To confirm, check the pod's events for a Killing event that names the " + p.kind +
			" probe of " + cv.lowerNoun() + " when its next run ends."}, i)
	d.confirmProbe(cv, p.kind, i)
}

// loggedSentence says what the container's own log shows of the probe.
func loggedSentence(o Observation) string {
	s := " The container's log shows the probe's request to " + o.Detail.Path
	if o.Status == 0 {
		return s + " rejected by this application."
	}
	return s + " returning HTTP " + itoa(o.Status) + "."
}

// patternPhrase relates how a run ended to the probe its loop is attributed to.
func patternPhrase(p restartPattern) string {
	return " The kubelet probably stopped it for its failing " + p.kind + " probe; no Killing event for this run is retained."
}
