package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// evidenceHeading is the heading shown for an evidence item. Collected Pod
// events share the generic summary "<Kind> event", which is part of the
// provider payload and must not change, so the readable heading is derived at
// presentation time from the structured fields already in the item's details.
// It names only what those fields state and falls back to the summary when
// they do not identify the event.
func evidenceHeading(item aianalysis.EvidenceItem) string {
	if item.Type != aianalysis.EvidenceEvent || !strings.HasSuffix(item.Summary, " event") {
		return item.Summary
	}
	fields := evidenceDetailFields(item.Details)
	reason := fields["reason"]
	if reason == "" {
		return item.Summary
	}
	if label := eventReasonLabel(reason, fields); label != "" {
		return reason + " · " + label
	}
	return reason
}

func eventReasonLabel(reason string, fields map[string]string) string {
	switch reason {
	case "Unhealthy":
		probe, status := fields["probe"], fields["probe_http_status"]
		if probe == "" || status == "" {
			return ""
		}
		return strings.ToUpper(probe[:1]) + probe[1:] + " probe HTTP " + status
	case "BackOff":
		return "Container restart backoff"
	case "Killing":
		label := "Container termination"
		if trigger, ok := strings.CutSuffix(fields["kubelet_restart_trigger"], "_probe_failure"); ok && trigger != "" {
			label += " after " + trigger + " probe failure"
		}
		return label
	case "FailedScheduling":
		if fields["scheduler_blocker"] == "unbound_pvc" {
			return "Unbound PersistentVolumeClaim"
		}
	}
	return ""
}

// evidenceDetailFields parses the "key=value; key=value" form of event details.
func evidenceDetailFields(details string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Split(details, "; ") {
		if key, value, ok := strings.Cut(part, "="); ok {
			fields[key] = value
		}
	}
	return fields
}
