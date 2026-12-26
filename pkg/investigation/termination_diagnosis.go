package investigation

// Termination findings and actions.
const (
	FindingExitNonZero       FindingCode = "container_exits_nonzero"
	FindingExitsSuccessfully FindingCode = "container_exits_successfully"
	FindingSignalTermination FindingCode = "container_terminated_by_signal"
	FindingStartFailed       FindingCode = "container_start_failed"
	FindingTerminatedUnknown FindingCode = "container_termination_unclassified"
	FindingRestartBackoff    FindingCode = "container_restart_backoff"

	ActionInspectRunLogs        ActionCode = "inspect_run_logs"
	ActionCheckRestartTrigger   ActionCode = "check_restart_trigger"
	ActionCheckProcessLifecycle ActionCode = "check_process_lifecycle"
	ActionInspectStartError     ActionCode = "inspect_start_error"
	ActionConfirmStableRun      ActionCode = "confirm_container_stable"
)

// termination reports how each container's latest run ended and, separately,
// Kubernetes' restart backoff. An exit code establishes how a run ended,
// never the application-level cause, and a restart count never establishes
// that a failure is deterministic. OOMKilled and exit code 137 belong to the
// memory family; image, configuration and initialization waits to theirs.
func (d *diagnosis) termination() error {
	for _, p := range d.view.pods {
		for _, cv := range p.containers {
			d.terminationOf(cv)
		}
	}
	return nil
}

// waitingElsewhere are waiting reasons another family explains.
func waitingElsewhere(reason string) bool {
	switch reason {
	case "ImagePullBackOff", "ErrImagePull", "ErrImageNeverPull", "InvalidImageName",
		"CreateContainerConfigError", "CreateContainerError", "PodInitializing", "ContainerCreating":
		return true
	}
	return false
}

func memoryTermination(d Detail) bool {
	return d.Reason == "OOMKilled" || (d.ExitCodeKnown && d.ExitCode == 137)
}

func (d *diagnosis) terminationOf(cv *containerView) {
	if cv.waiting != nil && waitingElsewhere(cv.waiting.Detail.Reason) {
		return
	}
	last := cv.lastRun()
	backoff, startWait := cv.waitingFor("CrashLoopBackOff"), cv.waitingFor("RunContainerError")
	n, _ := cv.restarts()
	switch {
	case last == nil && !backoff && !startWait:
		d.unexplainedRestarts(cv)
		return
	case last != nil && last == cv.terminated && n == 0 && last.Detail.ExitCodeKnown &&
		last.Detail.ExitCode == 0:
		return // a run that completed once and was not restarted is no failure
	}
	if last != nil && !memoryTermination(last.Detail) {
		d.terminated(cv, *last)
	}
	if startWait {
		w := *cv.waiting
		f := d.find(tierMechanism, Finding{Code: FindingStartFailed, Basis: BasisDirect,
			Strength: weakest(w), Target: cv.target, Support: ids(w), Limits: []Gap{gap(GapCauseUnverified)},
			Summary: cv.noun() + " is waiting with RunContainerError" + cv.restartPhrase() +
				": the container runtime could not start it."})
		d.inspectStart(cv, w, f)
		d.confirmStable(cv, f)
	}
	if backoff {
		d.backoff(cv, last)
	}
}

// terminated states how run ended and proposes the check that the ending
// supports.
func (d *diagnosis) terminated(cv *containerView, run Observation) {
	det := run.Detail
	subject := cv.noun() + "'s " + runPhrase(run)
	support := []Observation{run}
	limits := []Gap{gap(GapCauseUnverified)}
	var code FindingCode
	var summary string
	switch {
	case !det.ExitCodeKnown:
		code, summary = FindingTerminatedUnknown, subject+" ended with "+exitPhrase(det)+atPhrase(run.EvidenceAt)+"."
	case det.Reason == "StartError" || det.Reason == "ContainerCannotRun":
		code, summary = FindingStartFailed, subject+" could not start: Kubernetes reports "+exitPhrase(det)+
			atPhrase(run.EvidenceAt)+"."
	case det.ExitCode == 0:
		code, summary = FindingExitsSuccessfully, subject+" ended with "+exitPhrase(det)+atPhrase(run.EvidenceAt)+"."
		if p := cv.pod.policy; p != nil && p.Detail.Reason == "Always" && cv.role == nil {
			support = append(support, *p)
			summary += " The pod's restartPolicy Always starts the container again after any exit, including a successful one."
		}
	case endingSignal(det) > 0:
		code, summary = FindingSignalTermination, subject+" ended with "+exitPhrase(det)+
			atPhrase(run.EvidenceAt)+signalPhrase(det)+"."
	default:
		code, summary = FindingExitNonZero, subject+" ended with "+exitPhrase(det)+atPhrase(run.EvidenceAt)+"."
	}
	t := cv.runTier()
	kill, killed := cv.probeKill(&run, "")
	if killed {
		t = max(t, tierSupporting) // the probe finding explains the run's end
		// The kubelet stopped this run; the probe family states why.
		support, limits = append(support, kill), nil
		summary += " A kubelet Killing event for a failed " + kill.Detail.Probe.Kind + " probe falls within this run."
	} else if p, ok := cv.restartedByProbe(); ok {
		killed, t = true, max(t, tierSupporting) // probably: the probe finding says why and what is missing
		summary += patternPhrase(p)
	}
	if n, ok := cv.restarts(); ok && n > 1 {
		summary += " It has restarted " + countText(n) + " times; Kubernetes reports only how the last run ended."
	}
	if t == tierHistorical {
		limits = append(limits, gap(GapRecovered, *cv.ready))
		support = append(support, *cv.ready)
		summary += " The container is now running and ready."
	}
	f := d.find(t, Finding{Code: code, Basis: BasisDirect, Strength: weakest(support...),
		Target: cv.target, Support: ids(support...), Summary: summary, Limits: limits})
	switch {
	case killed:
	case code == FindingStartFailed:
		d.inspectStart(cv, run, f)
	case code == FindingExitsSuccessfully && (hasProbe(cv, ProbeLiveness) || hasProbe(cv, ProbeStartup)):
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckRestartTrigger, Target: run.Target,
			Support: ids(run), Summary: "Check the pod's events for Killing or failed liveness or startup probe events during " +
				cv.lowerNoun() + "'s " + runPhrase(run) + ": a process the kubelet stops can still exit 0."}, f)
	case code == FindingExitsSuccessfully:
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionCheckProcessLifecycle, Target: run.Target,
			Support: ids(run), Summary: "Check whether " + cv.lowerNoun() +
				"'s command is meant to keep running: its main process exits successfully, and Kubernetes starts it again."}, f)
	default:
		d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectRunLogs, Target: run.Target, Support: ids(run),
			Command: logCommand(cv, run.Target.Recency == RecencyPrevious),
			Summary: "Inspect the logs of " + cv.lowerNoun() + "'s " + runPhrase(run) +
				" for the error it reported before it exited; the exit code alone does not establish the application-level cause."}, f)
	}
	if t != tierHistorical {
		d.confirmStable(cv, f)
	}
}

// MaxSignal is the highest signal number Linux defines.
const MaxSignal = 64

// endingSignal is the signal a run ended on: the one Kubernetes reports, else
// the one its exit code stands for by the shells' 128+n convention. A number
// no signal has, such as 127 from exit code 255, is an ordinary exit status.
func endingSignal(d Detail) int {
	if d.Signal > 0 && d.Signal <= MaxSignal {
		return d.Signal
	}
	if n := d.ExitCode - 128; d.ExitCodeKnown && n > 0 && n <= MaxSignal {
		return n
	}
	return 0
}

func signalPhrase(d Detail) string {
	if d.Signal > 0 && d.Signal <= MaxSignal {
		return "; Kubernetes reports signal " + itoa(d.Signal) + ", and the sender is not reported"
	}
	return "; by convention this exit code means the process ended on signal " +
		itoa(endingSignal(d)) + ", which Kubernetes does not confirm, and the sender is not reported"
}

func hasProbe(cv *containerView, kind string) bool {
	_, ok := cv.probes[kind]
	return ok
}

// backoff distinguishes Kubernetes' restart delay from the termination that
// caused it. Without a reported termination, the backoff is all that is known.
func (d *diagnosis) backoff(cv *containerView, last *Observation) {
	w := *cv.waiting
	f := Finding{Code: FindingRestartBackoff, Basis: BasisDirect, Strength: weakest(w), Target: cv.target,
		Support: ids(w), Summary: cv.noun() + " is in CrashLoopBackOff" + cv.restartPhrase() +
			": Kubernetes is delaying the next start attempt. The backoff follows the terminations and is not their cause."}
	if last != nil {
		d.find(tierSupporting, f)
		return
	}
	f.Summary += " Kubernetes does not report how the last run ended."
	f.Limits = []Gap{gap(GapTerminationUnknown, w)}
	i := d.find(tierMechanism, f)
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectRunLogs, Target: cv.target, Support: ids(w),
		Command: logCommand(cv, true),
		Summary: "Inspect the logs of " + cv.lowerNoun() + "'s previous run" +
			" and the pod's events for how it ended; Kubernetes reports no termination details."}, i)
	d.confirmStable(cv, i)
}

// unexplainedRestarts records restarts of a running container whose
// terminations Kubernetes does not report: evidence of restarts, not of why.
func (d *diagnosis) unexplainedRestarts(cv *containerView) {
	run := cv.running()
	if run == nil || !run.Target.Run.RestartsKnown || run.Target.Run.Restarts == 0 {
		return
	}
	d.gap(gap(GapTerminationUnknown, *run))
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectRunLogs, Target: cv.target, Support: ids(*run),
		Command: logCommand(cv, true),
		Summary: cv.noun() + " has restarted " + plural(run.Target.Run.Restarts, "time", "times") +
			" without a reported termination; inspect its previous run's logs and the pod's events."})
}

// inspectStart checks what the runtime's own error, reported with o, names.
func (d *diagnosis) inspectStart(cv *containerView, o Observation, f int) {
	check := messageCheck(o.Detail.Message, cv.lowerNoun(), d.c.Target.Namespace, cv.image())
	if check == "" {
		check = "Read " + cv.lowerNoun() + "'s last state message and the pod's events" +
			" for the container runtime's start error."
	}
	d.act(Recommendation{Kind: ActionNextCheck, Code: ActionInspectStartError, Target: cv.target,
		Command: describeCommand(cv.pod), Summary: check}, f)
}

func (d *diagnosis) confirmStable(cv *containerView, f int) {
	summary := "Container " + cv.name + " stays Running and its restart count stops increasing."
	if cv.role != nil {
		summary = "Init container " + cv.name + " exits 0 and the pod's application containers start."
	}
	d.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmStableRun, Target: cv.target, Summary: summary}, f)
}
