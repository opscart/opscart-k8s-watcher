package main

import (
	"net/http"
	"strings"
	"time"
)

// AI analysis reasons from the cluster's current scan. While a cluster is not
// Reporting that scan is stale or absent, so a new provider call would turn
// out-of-date evidence into a fresh-looking analysis (and send it to an
// external provider). New calls are therefore refused server-side; a result
// generated earlier stays readable, labelled historical.

const aiReasonClusterNotReporting = "cluster_not_reporting"

// aiClusterBlock reports whether new AI analysis is blocked for cluster and,
// if so, why, in sanitized terms.
func (srv *server) aiClusterBlock(cluster string) (clusterAvailability, bool) {
	av := srv.getState(cluster).availability(time.Now())
	return av, av.State != availReporting
}

func aiBlockedMessage(av clusterAvailability) string {
	message := "AI analysis is paused because this cluster is " + strings.ToLower(av.State)
	if av.Reason != "" {
		message += " (" + av.Reason + ")"
	}
	return message + ". Any earlier analysis remains available as historical. New analysis resumes when the cluster is reporting again."
}

// requireReportingClusterForAI is the server-side gate for every handler that
// can call the AI provider. It writes the refusal and returns false when the
// cluster is not Reporting.
func (srv *server) requireReportingClusterForAI(w http.ResponseWriter, cluster string) bool {
	av, blocked := srv.aiClusterBlock(cluster)
	if !blocked {
		return true
	}
	writeWarRoomAIErrorWithReason(w, http.StatusServiceUnavailable, aiReasonClusterNotReporting, aiBlockedMessage(av))
	return false
}

// markAIPageHistorical adapts an Investigation AI page for a cluster that is
// not Reporting: any existing result is shown as stale/historical with its
// original generation time, and generation controls are withdrawn.
func (srv *server) markAIPageHistorical(data investigationAIPageData, cluster string) investigationAIPageData {
	av, blocked := srv.aiClusterBlock(cluster)
	if !blocked || data.Status == "NOT_CONFIGURED" {
		return data
	}
	data.CanGenerate, data.Regenerate, data.CanInvestigateDeeper = false, false, false
	if data.Result != nil {
		data.Status = "STALE"
		data.StaleReason = "Historical analysis: the cluster is " + strings.ToLower(av.State) +
			", so this result reflects evidence from " + data.EvidenceCaptured + " and may be out of date. New analysis is unavailable until the cluster is reporting again."
		return data
	}
	data.Status = "NOT_GENERATED"
	data.Message = aiBlockedMessage(av)
	return data
}
