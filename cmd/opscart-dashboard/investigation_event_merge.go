package main

import (
	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	corev1 "k8s.io/api/core/v1"
)

// A reason, timestamp or count cannot identify an Event. Repeated occurrences
// change counts and times, and separate probes can have the same reason.
func podEventKey(ev *corev1.Event, podUID string) string {
	ref := ev.InvolvedObject
	if ref.Kind != "Pod" || podUID == "" || string(ref.UID) != podUID || ev.UID == "" {
		return ""
	}
	return podUID + "\x00" + string(ev.UID)
}

// namedContainer is the container a kubelet event refers to, or "".
func namedContainer(ev *corev1.Event) string {
	if name, scope := parseFieldPath(ev.InvolvedObject.FieldPath); scope == pathApplication {
		return name
	}
	return ""
}

// Keep the richer live record in live order. Only suppress the corresponding
// scan observation. Missing or capped live data leaves scan evidence intact.
// Build a new slice so previews, citations and hashes share the same ordering
// without changing the underlying scan or a previously captured request.
func mergeIncidentEvidence(base, live []aianalysis.EvidenceItem) []aianalysis.EvidenceItem {
	out := make([]aianalysis.EvidenceItem, 0, len(base)+len(live))
scan:
	for _, item := range base {
		if item.Type == aianalysis.EvidenceEvent && item.PodEventKey != "" {
			for _, fresh := range live {
				if fresh.Type == aianalysis.EvidenceEvent && fresh.PodEventKey == item.PodEventKey {
					continue scan
				}
			}
		}
		out = append(out, item)
	}
	return append(out, live...)
}
