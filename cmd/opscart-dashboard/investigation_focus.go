package main

import (
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// The default focus container of a live investigation page: the one its
// header, Current observation, termination and probe evidence, resources,
// commands and default log selection describe. It is chosen from the pod
// and events the page already read, in this order:
//
//  1. the container the finding's link names, when the pod has it;
//  2. the container the latest scan attributed the finding to, which is the
//     one AI evidence is about (warRoomAITargetContainer), or as there an init
//     container that by now keeps the pod from starting. A container between
//     two failures runs and shows nothing of the finding;
//  3. the container whose own status or events show the finding's issue
//     type, the strongest evidence first;
//  4. an init container that keeps the pod from starting;
//  5. a container Kubernetes reports as waiting or terminated;
//  6. a valid kubectl.kubernetes.io/default-container annotation;
//  7. the pod's first container, as before.
//
// Specification and status order decide nothing above step 7: ties of equal
// evidence go to the container name, and the other matching containers are
// kept so the page can name them. Container names carry no weight, so a
// sidecar that shows the evidence is the focus like any other container.
// The operator's own choice in the log viewer is a separate control: it
// changes what is read, never this focus or the diagnosis.

// focusBasis says which step chose the focus.
type focusBasis string

const (
	focusByName         focusBasis = "named"
	focusByScan         focusBasis = "scan"
	focusByEvidence     focusBasis = "evidence"
	focusByBlockingInit focusBasis = "blocking_init"
	focusByFailure      focusBasis = "failing"
	focusByAnnotation   focusBasis = "annotation"
	focusByFallback     focusBasis = "fallback"
)

const defaultContainerAnnotation = "kubectl.kubernetes.io/default-container"

type pageFocus struct {
	Container string
	Basis     focusBasis
	Also      []string // other containers with the same evidence or attribution, by name
}

// focusCandidate is one container with its own status, if Kubernetes reports
// one.
type focusCandidate struct {
	name   string
	init   bool
	status *corev1.ContainerStatus
}

func focusCandidates(pod *corev1.Pod) []focusCandidate {
	out := make([]focusCandidate, 0, len(pod.Spec.InitContainers)+len(pod.Spec.Containers))
	for _, c := range pod.Spec.InitContainers {
		out = append(out, focusCandidate{name: c.Name, init: true, status: containerStatusNamed(pod.Status.InitContainerStatuses, c.Name)})
	}
	for _, c := range pod.Spec.Containers {
		out = append(out, focusCandidate{name: c.Name, status: containerStatusNamed(pod.Status.ContainerStatuses, c.Name)})
	}
	return out
}

// selectInvestigationFocus chooses the page's default focus container; named
// is the container the finding's link names, if any, and scanned what the
// scan attributed the finding to, nil when the finding is not in it. It is
// linear in the containers and events and reads nothing.
func selectInvestigationFocus(pod *corev1.Pod, issueType, named string, scanned *analyzer.ContainerAttribution, events []corev1.Event) pageFocus {
	candidates := focusCandidates(pod)
	if len(candidates) == 0 {
		return pageFocus{}
	}
	if named != "" && slices.ContainsFunc(candidates, func(c focusCandidate) bool { return c.name == named }) {
		return pageFocus{Container: named, Basis: focusByName}
	}
	probed := probeEventContainers(pod, events)
	blocking, _ := blockingInitContainer(pod)
	unready := probeInvestigationContainer(pod, "")
	score := func(c focusCandidate) focusScore { return issueEvidence(issueType, c, probed, blocking, unready) }
	if attributed := attributedCandidates(candidates, pod, scanned); len(attributed) > 0 {
		if blocking != nil {
			return pageFocus{Container: blocking.Name, Basis: focusByBlockingInit}
		}
		return attributedFocus(attributed, score)
	}
	if f, ok := strongest(candidates, score, focusByEvidence); ok {
		return f
	}
	if blocking != nil {
		return pageFocus{Container: blocking.Name, Basis: focusByBlockingInit}
	}
	failing := func(c focusCandidate) focusScore {
		if !c.init && c.status != nil && effectiveContainerState(*c.status) != "" {
			return focusScore{strength: 1}
		}
		return focusScore{}
	}
	if f, ok := strongest(candidates, failing, focusByFailure); ok {
		return f
	}
	if name := pod.Annotations[defaultContainerAnnotation]; name != "" &&
		slices.ContainsFunc(pod.Spec.Containers, func(c corev1.Container) bool { return c.Name == name }) {
		return pageFocus{Container: name, Basis: focusByAnnotation}
	}
	if len(pod.Spec.Containers) > 0 {
		return pageFocus{Container: pod.Spec.Containers[0].Name, Basis: focusByFallback}
	}
	return pageFocus{Container: candidates[0].name, Basis: focusByFallback}
}

// attributedCandidates are the containers the scan attributed the finding to
// that pod, the same instance, still has.
func attributedCandidates(candidates []focusCandidate, pod *corev1.Pod, scanned *analyzer.ContainerAttribution) []focusCandidate {
	if scanned == nil || scanned.PodUID != pod.UID {
		return nil
	}
	var out []focusCandidate
	for _, c := range candidates {
		if slices.Contains(scanned.Containers, c.name) {
			out = append(out, c)
		}
	}
	return out
}

// attributedFocus shows the attributed container with the strongest evidence
// now. The others stay named: the scan does not decide between them, and AI
// evidence then selects none.
func attributedFocus(attributed []focusCandidate, score func(focusCandidate) focusScore) pageFocus {
	f, ok := strongest(attributed, score, focusByScan)
	if !ok {
		f, _ = strongest(attributed, func(focusCandidate) focusScore { return focusScore{strength: 1} }, focusByScan)
	}
	f.Also = nil
	for _, c := range attributed {
		if c.name != f.Container {
			f.Also = append(f.Also, c.name)
		}
	}
	slices.Sort(f.Also)
	return f
}

// focusScore orders the evidence a container shows; restarts break ties
// only where the issue is the restart count itself.
type focusScore struct {
	strength int
	restarts int32
}

func (s focusScore) less(o focusScore) bool {
	return s.strength < o.strength || s.strength == o.strength && s.restarts < o.restarts
}

// strongest returns the candidate with the strongest positive score, the
// lowest name among equals, and the other equals in name order.
func strongest(candidates []focusCandidate, score func(focusCandidate) focusScore, basis focusBasis) (pageFocus, bool) {
	var best focusScore
	var names []string
	for _, c := range candidates {
		s := score(c)
		switch {
		case s.strength <= 0 || s.less(best):
		case best.less(s):
			best, names = s, []string{c.name}
		default:
			names = append(names, c.name)
		}
	}
	if len(names) == 0 {
		return pageFocus{}, false
	}
	slices.Sort(names)
	return pageFocus{Container: names[0], Basis: basis, Also: names[1:]}, true
}

// issueEvidence scores what a container's own status and events show of the
// issue type: 3 for its current state, 2 for its last termination or a
// probe event naming it, 1 for weaker status evidence. Exit code 137 alone
// is not an OOM kill. unready is the pod's only unready container, if
// exactly one is (probeInvestigationContainer): several unready containers
// say nothing about which one failed its probe.
func issueEvidence(issueType string, c focusCandidate, probed map[string]bool, blocking *corev1.Container, unready string) focusScore {
	s := c.status
	waiting, terminated, last := "", "", ""
	var exit int32
	if s != nil {
		if s.State.Waiting != nil {
			waiting = s.State.Waiting.Reason
		}
		if t := s.State.Terminated; t != nil {
			terminated, exit = t.Reason, t.ExitCode
		}
		if t := s.LastTerminationState.Terminated; t != nil {
			last = t.Reason
		}
	}
	switch store.CanonicalIssueType(issueType) {
	case store.IssueOOMKilled:
		switch {
		case terminated == "OOMKilled" || waiting == "OOMKilled":
			return focusScore{strength: 3}
		case last == "OOMKilled":
			return focusScore{strength: 2}
		}
	case store.IssueCrashLoop:
		switch {
		case waiting == "CrashLoopBackOff":
			return focusScore{strength: 3}
		case waiting == "Error" || s != nil && s.State.Terminated != nil && exit != 0:
			return focusScore{strength: 2}
		}
	case store.IssueImagePullBackOff:
		if imageFailure(waiting) {
			return focusScore{strength: 3}
		}
	case store.IssueProbeFailure:
		switch {
		case probed[c.name]:
			return focusScore{strength: 2}
		case c.name == unready && !c.init:
			return focusScore{strength: 1}
		}
	case store.IssuePodStartupBlocked:
		if blocking != nil && c.init && c.name == blocking.Name || imageFailure(waiting) || startFailure(waiting) {
			return focusScore{strength: 3}
		}
	case store.IssueHighRestartCount:
		if s != nil && !c.init && s.RestartCount > 10 {
			return focusScore{strength: 1, restarts: s.RestartCount}
		}
	}
	return focusScore{}
}

func imageFailure(reason string) bool {
	return reason == "ImagePullBackOff" || reason == "ErrImagePull" || reason == "InvalidImageName"
}

func startFailure(reason string) bool {
	return reason == "CreateContainerConfigError" || reason == "CreateContainerError" || reason == "RunContainerError"
}

// probeEventContainers names the containers an Unhealthy kubelet event
// attributes a probe failure to, by its field path: a probe rewritten by a
// service mesh is still reported against the container that declares it.
func probeEventContainers(pod *corev1.Pod, events []corev1.Event) map[string]bool {
	out := map[string]bool{}
	for i := range events {
		ev := &events[i]
		if ev.Reason != "Unhealthy" || !strings.Contains(ev.Message, "probe failed") {
			continue
		}
		if name := eventContainerName(ev, pod); name != "" {
			out[name] = true
		}
	}
	return out
}

// focusNote says when the focus is not established for one container: other
// containers show the same evidence, or nothing attributes the finding to a
// container of a multi-container pod.
func focusNote(pod *corev1.Pod, f pageFocus) string {
	switch {
	case len(f.Also) > 0 && f.Basis == focusByScan:
		return "The scan attributes this finding to several containers: also to " + containerList(f.Also) + ". This page shows " + f.Container +
			"; select another container in Container logs to inspect it."
	case len(f.Also) > 0:
		return "Kubernetes reports the same evidence for " + containerList(f.Also) + ". This page shows " + f.Container +
			"; select another container in Container logs to inspect it."
	case len(pod.Spec.Containers)+len(pod.Spec.InitContainers) < 2:
		return ""
	case f.Basis == focusByAnnotation:
		return "No container status or event attributes this finding to one container. This page shows " + f.Container +
			", the pod's default container."
	case f.Basis == focusByFallback:
		return "No container status or event attributes this finding to one container. This page shows " + f.Container +
			", the first container in the pod specification."
	}
	return ""
}

func containerList(names []string) string {
	if len(names) == 1 {
		return "container " + names[0]
	}
	return "containers " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
