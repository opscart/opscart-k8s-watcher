package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
)

// failureEvidence is the most specific failure the page can state for the
// focus container, built only from the pod and the pod events the page has
// already read. Headline is empty when the evidence does not support a more
// specific heading than the observation's generic one; the block is then
// still shown, with Notes saying what is missing or why it is not attributed.
//
// It reports what Kubernetes observed and when. It never states why a
// container restarted: an event or termination reason is evidence at a time,
// not a confirmed cause.
type failureEvidence struct {
	Headline string
	Title    string
	Rows     []investigationRow
	Notes    []string

	// probe is the kind of the probe failure shown, and caution the sentence
	// of Notes that keeps it apart from the restarts (supportDiagnosis).
	probe, caution string
}

// supportDiagnosis relates the probe failure shown to v, when v attributes
// the restarts of container to that probe by their repeated pattern: the
// failure is then part of that evidence, even from before the latest run.
func (e *failureEvidence) supportDiagnosis(v *localDiagnosisView, container string) {
	if e == nil || e.caution == "" || v == nil || attributedProbe(v.Result, container) != e.probe {
		return
	}
	for i, note := range e.Notes {
		e.Notes[i] = strings.Replace(note, e.caution, "It supports the diagnosis that this probe probably causes the restarts.", 1)
	}
}

// attributedProbe is the kind of the probe that r's restart pattern names for
// container, empty when there is none.
func attributedProbe(r investigation.Result, container string) string {
	ix := newIntelIndex(r)
	for _, f := range r.Findings {
		if f.Code != investigation.FindingProbeRestart || f.Certainty != investigation.CertaintyProbable || f.Target.Container != container {
			continue
		}
		if o, ok := ix.cited(f, investigation.CodeProbeConfigured); ok {
			return o.Detail.Probe.Kind
		}
	}
	return ""
}

func buildFailureEvidence(issueType string, pod *corev1.Pod, focus string,
	events []corev1.Event, eventsKnown bool, now time.Time) *failureEvidence {
	if pod == nil || focus == "" {
		return nil
	}
	switch store.CanonicalIssueType(issueType) {
	case store.IssueProbeFailure:
		return probeFailureEvidence(pod, focus, events, eventsKnown, now)
	case store.IssueOOMKilled:
		return oomEvidence(pod, focus, now)
	case store.IssueImagePullBackOff:
		return imagePullEvidence(pod, focus, events, eventsKnown, now)
	}
	return nil
}

// podKubeletEvent accepts a kubelet event about this pod: same namespace,
// kind, name and UID. Name alone never joins, so an event left by an earlier
// pod of the same name is not used.
func podKubeletEvent(event *corev1.Event, pod *corev1.Pod) bool {
	ref := event.InvolvedObject
	return pod.UID != "" && ref.Kind == "Pod" && ref.UID == pod.UID && ref.Name == pod.Name &&
		ref.Namespace == pod.Namespace && kubeletReported(event)
}

// eventContainer applies the readiness projection's fieldPath rules. mine is
// true only when the event names the focus container, or names none in a pod
// whose only application container is the focus. podScoped is true for an
// event that names no container in a multi-container pod: it concerns the
// pod but cannot be attributed. Events about another, a non-application or a
// malformed container reference are neither.
func eventContainer(event *corev1.Event, pod *corev1.Pod, focus string) (mine, podScoped bool) {
	name, scope := parseFieldPath(event.InvolvedObject.FieldPath)
	switch scope {
	case pathApplication:
		return name == focus, false
	case pathPod:
		single := len(pod.Spec.Containers) == 1 && pod.Spec.Containers[0].Name == focus
		return single, !single
	}
	return false, false
}

// newestEvent picks the latest occurrence; events without a known time sort last.
func newestEvent(events []*corev1.Event) *corev1.Event {
	var best *corev1.Event
	var bestAt time.Time
	for _, event := range events {
		at, known := eventOccurrence(event)
		if best == nil || (known && at.After(bestAt)) {
			best = event
			if known {
				bestAt = at
			}
		}
	}
	return best
}

var probeKinds = []struct{ kind, prefix string }{
	{"Liveness", livenessFailedPrefix}, {"Readiness", readinessFailedPrefix}, {"Startup", startupFailedPrefix},
}

// probeKindOf reads the kubelet's "<Type> probe failed: <output>" message.
func probeKindOf(message string) (kind, output string) {
	message = strings.TrimSpace(message)
	for _, k := range probeKinds {
		if rest, ok := strings.CutPrefix(message, k.prefix); ok {
			return k.kind, rest
		}
	}
	return "", ""
}

const probeEvidenceTitle = "Probe evidence"

func probeFailureEvidence(pod *corev1.Pod, focus string, events []corev1.Event, eventsKnown bool, now time.Time) *failureEvidence {
	out := &failureEvidence{Title: probeEvidenceTitle}
	if c := applicationContainer(pod, focus); c != nil && c.ReadinessProbe == nil && c.LivenessProbe == nil && c.StartupProbe == nil {
		out.Notes = []string{focus + " defines no readiness, liveness or startup probe, so Kubernetes has no probe of it that can fail."}
		return out
	}
	if !eventsKnown {
		out.Notes = []string{"Kubernetes events could not be read, so probe failure evidence is unknown."}
		return out
	}
	var mine, podScoped []*corev1.Event
	for i := range events {
		event := &events[i]
		if event.Type != corev1.EventTypeWarning || event.Reason != "Unhealthy" || !podKubeletEvent(event, pod) {
			continue
		}
		if kind, _ := probeKindOf(event.Message); kind == "" {
			continue
		}
		switch attributed, scoped := eventContainer(event, pod, focus); {
		case attributed:
			mine = append(mine, event)
		case scoped:
			podScoped = append(podScoped, event)
		}
	}
	event := newestEvent(mine)
	if event == nil {
		if scoped := newestEvent(podScoped); scoped != nil {
			kind, _ := probeKindOf(scoped.Message)
			out.Title = "Pod probe event"
			out.Rows = append([]investigationRow{rowOf("Probe type", kind)}, probeEventRows(scoped, now)...)
			out.Notes = []string{fmt.Sprintf(
				"The event does not name a container and this pod has %d containers, so it is not attributed to %s.",
				len(pod.Spec.Containers), focus)}
			return out
		}
		out.Notes = []string{"No kubelet probe failure event for " + focus + " is currently available. " +
			"Kubernetes keeps events for a limited time (one hour by default)."}
		return out
	}

	kind, output := probeKindOf(event.Message)
	out.probe = strings.ToLower(kind)
	view, threshold := configuredProbe(pod, focus, kind)
	out.Rows = append([]investigationRow{
		rowOf("Probe type", kind),
		rowOf("Configured endpoint", orNotConfigured(view.Handler)),
	}, probeEventRows(event, now)...)
	out.Rows = append(out.Rows, rowOf("Failure threshold", threshold))

	at, known := eventOccurrence(event)
	since, runKnown := latestRunStart(pod, focus)
	switch {
	case !known:
		out.Notes = []string{"The event does not report when the failure last occurred, so it cannot be placed relative to the latest run."}
	case runKnown && at.Before(since):
		out.Title = "Earlier probe failure"
		out.caution = "It is not evidence about the latest restart."
		out.Notes = []string{fmt.Sprintf("Last observed %s, before the latest run of %s began at %s. %s",
			observationTime(at), focus, observationTime(since), out.caution)}
	default:
		out.Headline = kind + " probe failed"
		if status := httpStatus(output); status != 0 {
			out.Headline = fmt.Sprintf("%s probe returned HTTP %d", kind, status)
		}
		note := "The event records the failed probe."
		if hasRestartEvidence(containerStatusNamed(pod.Status.ContainerStatuses, focus)) {
			out.caution = "It does not by itself establish why the container last restarted."
			note += " " + out.caution
		}
		out.Notes = []string{note}
	}
	return out
}

// hasRestartEvidence reports that Kubernetes records a restart or an ended
// run of the container, so there is a restart the probe could be mistaken
// to explain.
func hasRestartEvidence(status *corev1.ContainerStatus) bool {
	return status != nil && (status.RestartCount > 0 || status.State.Terminated != nil ||
		status.LastTerminationState.Terminated != nil)
}

// probeEventRows describe one probe event. The response is an HTTP status
// only when the kubelet output is exactly its HTTP failure text.
func probeEventRows(event *corev1.Event, now time.Time) []investigationRow {
	_, output := probeKindOf(event.Message)
	response := "Not reported as an HTTP status"
	if status := httpStatus(output); status != 0 {
		response = fmt.Sprintf("HTTP %d", status)
	}
	rows := []investigationRow{rowOf("Observed response", response), rowOf("Last observed failure", eventWhen(event, now))}
	if event.Count > 1 {
		rows = append(rows, rowOf("Occurrences", formatCount(int(event.Count))))
	}
	return rows
}

func eventWhen(event *corev1.Event, now time.Time) string {
	at, known := eventOccurrence(event)
	if !known {
		return ""
	}
	return whenLabel(at, now)
}

// whenLabel is an absolute UTC time with its age. A time after now (clock
// skew between the cluster and OpsCart) keeps only the absolute time rather
// than claiming it happened "0 seconds ago".
func whenLabel(at, now time.Time) string {
	if at.After(now) {
		return observationTime(at)
	}
	return observationTime(at) + " · " + elapsedWords(now.Sub(at)) + " ago"
}

// latestRunStart is when the run that ended at the latest restart began: the
// previous run's start when one is reported, otherwise the current run's.
// Events from either run are about the latest restart; older ones are not.
func latestRunStart(pod *corev1.Pod, focus string) (time.Time, bool) {
	status := focusStatus(pod, focus)
	if status == nil {
		return time.Time{}, false
	}
	switch {
	case status.LastTerminationState.Terminated != nil && !status.LastTerminationState.Terminated.StartedAt.IsZero():
		return status.LastTerminationState.Terminated.StartedAt.Time, true
	case status.State.Running != nil && !status.State.Running.StartedAt.IsZero():
		return status.State.Running.StartedAt.Time, true
	case status.State.Terminated != nil && !status.State.Terminated.StartedAt.IsZero():
		return status.State.Terminated.StartedAt.Time, true
	}
	return time.Time{}, false
}

func focusStatus(pod *corev1.Pod, focus string) *corev1.ContainerStatus {
	if status := containerStatusNamed(pod.Status.ContainerStatuses, focus); status != nil {
		return status
	}
	return containerStatusNamed(pod.Status.InitContainerStatuses, focus)
}

func focusSpec(pod *corev1.Pod, focus string) *corev1.Container {
	for _, list := range [][]corev1.Container{pod.Spec.Containers, pod.Spec.InitContainers} {
		for i := range list {
			if list[i].Name == focus {
				return &list[i]
			}
		}
	}
	return nil
}

// configuredProbe is the focus container's current spec for the probe kind
// the event reports, and its failure threshold ("" when not set).
func configuredProbe(pod *corev1.Pod, focus, kind string) (probeView, string) {
	spec := focusSpec(pod, focus)
	if spec == nil {
		return probeView{Kind: kind}, ""
	}
	probe := map[string]*corev1.Probe{"Liveness": spec.LivenessProbe, "Readiness": spec.ReadinessProbe,
		"Startup": spec.StartupProbe}[kind]
	threshold := ""
	if probe != nil && probe.FailureThreshold > 0 {
		threshold = fmt.Sprintf("%d consecutive failure", probe.FailureThreshold)
		if probe.FailureThreshold != 1 {
			threshold += "s"
		}
	}
	return describeProbe(kind, probe), threshold
}

func orNotConfigured(handler string) string {
	if handler == "" {
		return "Not configured"
	}
	return handler
}

func oomEvidence(pod *corev1.Pod, focus string, now time.Time) *failureEvidence {
	status := focusStatus(pod, focus)
	if status == nil {
		return nil
	}
	out := &failureEvidence{Title: "Termination evidence"}
	term := status.State.Terminated
	current := term != nil && term.Reason == "OOMKilled"
	if !current {
		term = status.LastTerminationState.Terminated
	}
	if term == nil || term.Reason != "OOMKilled" {
		out.Notes = []string{"Kubernetes does not currently report an OOMKilled termination for " + focus + "."}
		return out
	}
	if current {
		out.Headline = "Container " + focus + " was OOMKilled"
	} else {
		out.Headline = "Previous run of " + focus + " was OOMKilled"
		out.Notes = []string{"This is how the previous run ended. The current state is shown under Current observation."}
	}
	when := ""
	if !term.FinishedAt.IsZero() {
		when = whenLabel(term.FinishedAt.Time, now)
	}
	out.Rows = []investigationRow{rowOf("Exit code", fmt.Sprintf("%d", term.ExitCode)), rowOf("Terminated at", when)}
	if spec := buildInvestigationContainerSpec(pod, focus); spec != nil {
		out.Rows = append(out.Rows, rowOf("Memory limit", spec.MemoryLimit), rowOf("Memory request", spec.MemoryRequest))
	}
	return out
}

const pullFailedPrefix = "Failed to pull image"

func imagePullEvidence(pod *corev1.Pod, focus string, events []corev1.Event, eventsKnown bool, now time.Time) *failureEvidence {
	status, spec := focusStatus(pod, focus), focusSpec(pod, focus)
	if status == nil || spec == nil {
		return nil
	}
	out := &failureEvidence{Title: "Image pull evidence"}
	waiting := status.State.Waiting
	if waiting == nil || (waiting.Reason != "ImagePullBackOff" && waiting.Reason != "ErrImagePull") {
		out.Notes = []string{"Kubernetes does not currently report an image pull failure for " + focus + "."}
		return out
	}
	if spec.Image != "" {
		out.Headline = "Kubernetes cannot pull image " + spec.Image
	}
	out.Rows = []investigationRow{rowOf("Image", spec.Image), rowOf("Waiting reason", waiting.Reason)}
	if !eventsKnown {
		out.Notes = []string{"Kubernetes events could not be read, so the reported pull error is unknown."}
		return out
	}
	var pulls []*corev1.Event
	for i := range events {
		event := &events[i]
		if event.Type == corev1.EventTypeWarning && event.Reason == "Failed" && podKubeletEvent(event, pod) &&
			strings.HasPrefix(strings.TrimSpace(event.Message), pullFailedPrefix) {
			if mine, _ := eventContainer(event, pod, focus); mine {
				pulls = append(pulls, event)
			}
		}
	}
	if event := newestEvent(pulls); event != nil {
		out.Rows = append(out.Rows, rowOf("Reported error", strings.TrimSpace(event.Message)),
			rowOf("Last pull failure", eventWhen(event, now)))
	} else {
		out.Notes = []string{"No kubelet pull failure event for " + focus + " is currently available."}
	}
	return out
}

// elapsedWords is the Evidence page's wording for a duration: "45 seconds",
// "1 minute", "3 hours", "12 days". Negative durations (clock skew) read as 0.
func elapsedWords(d time.Duration) string {
	unit, n := "second", int(max(d, 0)/time.Second)
	switch {
	case d >= 24*time.Hour:
		unit, n = "day", int(d/(24*time.Hour))
	case d >= time.Hour:
		unit, n = "hour", int(d/time.Hour)
	case d >= time.Minute:
		unit, n = "minute", int(d/time.Minute)
	}
	if n != 1 {
		unit += "s"
	}
	return formatCount(n) + " " + unit
}

// applicationContainer is the named application container of the pod spec.
func applicationContainer(pod *corev1.Pod, name string) *corev1.Container {
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == name {
			return &pod.Spec.Containers[i]
		}
	}
	return nil
}
