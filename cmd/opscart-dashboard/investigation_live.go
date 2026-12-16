package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// investigationLiveTimeout (a variable only so tests can shorten it) bounds all live Kubernetes reads for one
// investigation page. It is derived from the request's own context, so a
// disconnected browser still cancels the reads.
var investigationLiveTimeout = 12 * time.Second

// liveFailureLabel turns a live-read error into a sanitized label. Only an
// actual Kubernetes NotFound may be reported as "the pod no longer exists"
// (callers check apierrors.IsNotFound first); everything else says why the
// read failed, never what the raw error contained.
func liveFailureLabel(err error) string {
	failure := acquisition.ClassifyFailure(err)
	switch {
	case failure == acquisition.FailureCredential:
		return "Credential provider failure"
	case errors.Is(err, context.DeadlineExceeded):
		return "Request timed out"
	case failure == acquisition.FailureAuthentication:
		return "Authentication failed"
	case failure == acquisition.FailurePermission:
		return "Permission denied"
	case failure == acquisition.FailureUnreachable:
		return "Connection failed"
	default:
		return "Request failed"
	}
}

// liveClientFailureLabel labels a failure to construct the live client.
func liveClientFailureLabel(err error) string {
	if classifyClientError(err) == acquisition.FailureCredential {
		return "Credential provider failure"
	}
	return "Cluster client could not be created"
}

// renderRetainedInvestigation serves an investigation for an incident whose
// live Kubernetes data cannot be read. It shows only what OpsCart already
// holds — the incident record, timeline and last scan — and says plainly
// that live pod details, events and logs are unavailable. Nothing is
// invented, and no log content is ever stored.
func (srv *server) renderRetainedInvestigation(w http.ResponseWriter, ctx string, data investigationPageData, podName, issueType, reason string) {
	now := time.Now()
	av := srv.getState(ctx).availability(now)
	data.LiveUnavailable = true
	data.LiveUnavailableReason = reason
	// Reported for context only: this request's failure never changes the
	// cluster's availability, which reflects acquisition health.
	data.ClusterNotReporting = av.State != availReporting
	data.AvailabilityState, data.AvailabilityReason = av.State, av.Reason
	data.ScannedAtMs = 0
	if !av.LastScan.IsZero() {
		data.ScannedAtMs = av.LastScan.UnixMilli()
		data.LastScanLabel = av.LastScan.UTC().Format("2006-01-02 15:04:05") + " UTC"
	}

	fp := store.WorkloadFingerprintForPod(data.Namespace, podName, issueType)
	if rec, err := srv.db.GetIncidentHistory(ctx, fp); err == nil && rec != nil {
		data.FirstDetected = firstDetectedLabel(rec.FirstSeen)
		data.LastObserved = rec.LastSeen.UTC().Format("2006-01-02 15:04:05") + " UTC"
		data.IncidentStatus = rec.Status
		data.HasIncidentRecord = true
	}
	if events, err := srv.db.GetIncidentTimeline(ctx, fp); err == nil {
		data.Timeline = events
		if n := len(events); n > 0 {
			last := events[n-1]
			data.RecordedSeverity = last.Severity
			if last.RestartCount > 0 {
				data.RecordedRestarts = int32(last.RestartCount)
			}
		}
	}
	data.OperationalSummary = fmt.Sprintf(
		"Live details for this pod cannot be retrieved right now (%s). The information below is retained from earlier scans; the pod's current state is unknown.", reason)
	data.Commands = []string{
		fmt.Sprintf("kubectl describe pod %s -n %s", podName, data.Namespace),
		fmt.Sprintf("kubectl get events -n %s --field-selector involvedObject.name=%s --sort-by='.lastTimestamp'", data.Namespace, podName),
	}
	renderInvestigation(w, data)
}
