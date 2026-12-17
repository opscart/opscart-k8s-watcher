package main

import (
	"log"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// namespaceIncidentResource is the resource the incident writer records for
// namespace findings: collectWarRoomIssues reports them with Resource
// "namespace", and acquisition derives their fingerprint from it with
// WorkloadFingerprintForPod. Readers must derive the same identity.
const namespaceIncidentResource = "namespace"

func namespaceIncidentFingerprint(namespace, issueType string) string {
	return store.WorkloadFingerprintForPod(namespace, namespaceIncidentResource, issueType)
}

// loadTimeline reads the retained incident timeline for one cluster. The
// page always renders the timeline section once it was looked up, so an
// empty history or a failed read is stated rather than hidden.
func (srv *server) loadTimeline(data *investigationPageData, cluster, fp string) {
	data.TimelineChecked = true
	events, err := srv.db.GetIncidentTimeline(cluster, fp)
	if err != nil {
		log.Printf("investigation: reading incident timeline: %v", err)
		data.TimelineFailed = true
		return
	}
	data.Timeline = events
}
