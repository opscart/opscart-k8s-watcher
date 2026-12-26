package main

import (
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// events derives observations from the pod's own events, newest first so the
// observation bound keeps recent evidence. Only events whose involved object
// is this pod by namespace, name and UID are read, so an earlier pod of the
// same name contributes nothing. Only the latest FailedScheduling event is
// read for blockers.
func (b *caseBuilder) events() {
	pod := b.ev.pod
	if b.ev.eventsErr != nil {
		b.add("event", "event-list", investigation.Observation{Code: investigation.CodeEventLookupFailed,
			Source: investigation.SourceResource, Target: b.target("", ""),
			Detail: investigation.Detail{Reason: unavailableReason(b.ev.eventsErr)}})
		return
	}
	events := make([]*corev1.Event, 0, len(b.ev.events))
	for i := range b.ev.events {
		if ev := &b.ev.events[i]; aboutPod(ev, pod) {
			events = append(events, ev)
		}
	}
	slices.SortStableFunc(events, func(x, y *corev1.Event) int {
		a, aKnown := eventOccurrence(x)
		c, cKnown := eventOccurrence(y)
		switch {
		case aKnown != cKnown && aKnown:
			return -1
		case aKnown != cKnown:
			return 1
		}
		return c.Compare(a)
	})
	scheduled := false
	for _, ev := range events {
		at, _ := eventOccurrence(ev)
		message := strings.TrimSpace(ev.Message)
		switch {
		case ev.Reason == "Unhealthy" && kubeletReported(ev):
			b.probeEvent(ev, at, message)
		case ev.Reason == "Killing" && kubeletReported(ev) && probeKillKind(message) != "":
			b.add("event", eventRef(ev), investigation.Observation{Code: investigation.CodeProbeRestart,
				Source: investigation.SourceKubeletEvent, Target: b.target(eventContainerName(ev, pod), ""), EvidenceAt: at,
				Detail: investigation.Detail{Count: eventCount(ev), Probe: investigation.ProbeDetail{Kind: probeKillKind(message)}}})
		case ev.Reason == "Failed" && kubeletReported(ev) && strings.HasPrefix(message, pullFailedPrefix):
			b.pullEvent(ev, at, message)
		case ev.Reason == "FailedScheduling" && !scheduled && schedulerReported(ev):
			scheduled = true
			b.schedulingEvent(ev, at, message)
		case ev.Reason == "FailedMount" && kubeletReported(ev), ev.Reason == "FailedAttachVolume":
			b.add("event", eventRef(ev), investigation.Observation{Code: investigation.CodeVolumeFailed,
				Source: eventSource(ev), Target: b.target("", ""), EvidenceAt: at,
				Detail: investigation.Detail{Reason: ev.Reason, Count: eventCount(ev), Message: b.messages.Explain(message)}})
		}
	}
}

// aboutPod accepts an event about this pod incarnation only.
func aboutPod(ev *corev1.Event, pod *corev1.Pod) bool {
	ref := ev.InvolvedObject
	return pod.UID != "" && ref.Kind == "Pod" && ref.UID == pod.UID && ref.Name == pod.Name &&
		(ref.Namespace == "" || ref.Namespace == pod.Namespace) && (ev.Namespace == "" || ev.Namespace == pod.Namespace)
}

func schedulerReported(ev *corev1.Event) bool {
	return strings.HasSuffix(ev.Source.Component, "scheduler") || strings.HasSuffix(ev.ReportingController, "scheduler")
}

func eventSource(ev *corev1.Event) investigation.Source {
	if kubeletReported(ev) {
		return investigation.SourceKubeletEvent
	}
	return investigation.SourceClusterEvent
}

// eventRef cites the event by UID when it has a safe one.
func eventRef(ev *corev1.Event) string {
	if safeEventUID(string(ev.UID)) {
		return "event:" + string(ev.UID)
	}
	return "event"
}

func eventCount(ev *corev1.Event) int {
	if ev.Series != nil && ev.Series.Count > 0 {
		return int(ev.Series.Count)
	}
	return int(max(ev.Count, 1))
}

// eventContainerName names the container an event's fieldPath references,
// init or application. A pod-scoped event is attributed only in a pod with a
// single application container and no init containers, as the readiness
// projection does; a malformed reference names none.
func eventContainerName(ev *corev1.Event, pod *corev1.Pod) string {
	path := ev.InvolvedObject.FieldPath
	if path == "" {
		if len(pod.Spec.Containers) == 1 && len(pod.Spec.InitContainers) == 0 {
			return pod.Spec.Containers[0].Name
		}
		return ""
	}
	for _, prefix := range []string{"spec.containers{", "spec.initContainers{"} {
		if name, ok := strings.CutPrefix(path, prefix); ok {
			if name, ok = strings.CutSuffix(name, "}"); ok && dnsLabel(name) {
				return name
			}
		}
	}
	return ""
}

var probeEventCodes = map[string]investigation.Code{"Liveness": investigation.CodeLivenessFailed,
	"Readiness": investigation.CodeProbeFailed, "Startup": investigation.CodeStartupFailed}

func (b *caseBuilder) probeEvent(ev *corev1.Event, at time.Time, message string) {
	kind, output := probeKindOf(message)
	if kind == "" {
		return
	}
	status, reason := probeOutput(output)
	b.add("event", eventRef(ev), investigation.Observation{Code: probeEventCodes[kind],
		Source: investigation.SourceKubeletEvent, Target: b.target(eventContainerName(ev, b.ev.pod), ""),
		EvidenceAt: at, Status: status, Detail: investigation.Detail{Reason: reason, Count: eventCount(ev)}})
}

func (b *caseBuilder) pullEvent(ev *corev1.Event, at time.Time, message string) {
	name := eventContainerName(ev, b.ev.pod)
	if name == "" {
		return
	}
	image := ""
	if spec := focusSpec(b.ev.pod, name); spec != nil {
		image = spec.Image
	}
	d := investigation.Detail{Reason: pullReason(message), Count: eventCount(ev)}
	if d.Reason == investigation.PullOther {
		d.Message = b.messages.Explain(message)
	}
	if keyToken.MatchString(strings.NewReplacer("/", ".", ":", ".", "@", ".").Replace(image)) {
		d.Image, d.Host = image, registryHost(image)
	}
	b.add("event", eventRef(ev), investigation.Observation{Code: investigation.CodeImagePullFailed,
		Source: investigation.SourceKubeletEvent, Target: b.target(name, ""), EvidenceAt: at, Detail: d})
}

func (b *caseBuilder) schedulingEvent(ev *corev1.Event, at time.Time, message string) {
	ref := eventRef(ev)
	b.add("event", ref, investigation.Observation{Code: investigation.CodeSchedulingFailed,
		Source: investigation.SourceClusterEvent, Target: b.target("", ""), EvidenceAt: at,
		Detail: investigation.Detail{Reason: "FailedScheduling", Count: eventCount(ev)}})
	for _, blocker := range schedulingBlockers(message) {
		d := investigation.Detail{Reason: blocker.reason, Key: blocker.key, Count: blocker.nodes}
		if blocker.claim != "" {
			d.Resource = investigation.Ref{Kind: "PersistentVolumeClaim", Name: blocker.claim}
		}
		b.add("event", ref, investigation.Observation{Code: investigation.CodeSchedulingBlocker,
			Source: investigation.SourceClusterEvent, Target: b.target("", ""), EvidenceAt: at, Detail: d})
	}
}
