package investigation

import "slices"

// An operator who asks for a container's previous run asks about that run.
// Its failure stays the subject of the diagnosis when Kubernetes has since
// started another run; the newer run's state is reported beside it and is
// neither explained by the earlier log nor a reason to hide it.

// selectedPast reports whether t names the run that Kubernetes itself
// reports as the last to end, read in place of the run that followed it. The
// container ID decides: an older or unconfirmed run is history. So is any
// ended run when the newer run was read too, or when the container has
// recovered while another container of the pod is failing now.
func (l *localDiagnosis) selectedPast(cv *containerView, t Target) bool {
	now := cv.running()
	if now == nil || cv.previous == nil || t.Run.ContainerID == "" || cv.previous.Target.Run.ContainerID != t.Run.ContainerID {
		return false
	}
	if slices.ContainsFunc(l.in.Reads, func(r LogRead) bool {
		return r.Outcome == ReadLines && r.Target.PodUID == t.PodUID && r.Target.Container == t.Container && r.Target.Run.ContainerID == now.Target.Run.ContainerID
	}) {
		return false
	}
	return now == cv.unready || !slices.ContainsFunc(l.findings[:l.kube], func(f draftFinding) bool {
		return f.tier == tierMechanism && f.Target.PodUID == t.PodUID && f.Target.Container != "" && f.Target.Container != t.Container
	})
}

// raiseSelectedEnd ranks how a selected past run ended with the failure its
// log reported: both describe that one execution, so whatever outranks an
// application failure in a run that just ended, such as OOMKilled, does so
// here. A termination the kubelet caused keeps its place behind the probe
// finding that explains it.
func (l *localDiagnosis) raiseSelectedEnd() {
	for _, ai := range l.apps {
		if l.findings[ai].tier != tierMechanism {
			continue
		}
		o, ok := l.logObservation(l.findings[ai].Finding)
		if !ok {
			continue
		}
		cv := l.containerOf(o.Target)
		if cv == nil || !l.selectedPast(cv, o.Target) {
			continue
		}
		for ki := range l.findings[:l.kube] {
			f := &l.findings[ki]
			run, known := l.runOf(f.Finding)
			family, _ := FindingFamily(f.Code)
			if known && run.ID == cv.previous.ID && (family == FamilyTermination || family == FamilyMemory) &&
				!slices.ContainsFunc(f.Support, func(id string) bool { return l.obs[id].Code == CodeProbeRestart }) {
				f.tier = tierMechanism
			}
		}
	}
}

// aboutOtherRun reports a Kubernetes finding bound to a run other than the
// selected past run a finding is about: its state is not that run's impact.
func (l *localDiagnosis) aboutOtherRun(k, primary Finding) bool {
	o, ok := l.logObservation(primary)
	if !ok {
		return false
	}
	cv := l.containerOf(o.Target)
	if cv == nil || !l.selectedPast(cv, o.Target) || k.Target.Container != o.Target.Container {
		return false
	}
	run, known := l.runOf(k)
	return known && run.Target.Run.ContainerID != o.Target.Run.ContainerID
}
