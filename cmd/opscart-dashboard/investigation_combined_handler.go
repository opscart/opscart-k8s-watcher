package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const (
	localAnalysisPath    = "/api/investigation/local-analysis"
	localAnalysisTimeout = 10 * time.Second
	localAnalysisMaxForm = 4 << 10
	maxLocalAnalyses     = 2
)

// handleLocalLogAnalysis runs one local log analysis that an operator
// explicitly requested for one run of one container of the pod under active
// investigation, and returns the unified local diagnosis: as JSON, or as the
// Evidence page's OpsCart Intelligence panel body when the request accepts
// text/html (wantsIntelligencePanel). It is internal to
// the dashboard: POST from the same origin, behind the dashboard's
// authentication, with the selection in a form body so no identifier reaches
// a URL. It requires local log reads to be enabled and never consults the AI
// settings or the log transmission policy; it calls no provider, stores
// nothing and returns no log content. The process runs at
// most maxLocalAnalyses at once.
func (srv *server) handleLocalLogAnalysis(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Vary", "Accept")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeInvestigationLogError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !sameOriginWarRoomAIRequest(r) {
		writeInvestigationLogError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if !srv.permitsLocalLogReads() {
		writeLocalAnalysisError(w, http.StatusNotFound, "disabled", "local log analysis is disabled")
		return
	}
	cluster := srv.activeCtx(r)
	if !srv.configuredCluster(cluster) {
		writeInvestigationLogError(w, http.StatusBadRequest, "invalid cluster")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/x-www-form-urlencoded" {
		writeInvestigationLogError(w, http.StatusUnsupportedMediaType, "use application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, localAnalysisMaxForm)
	req, issueType, ok := localLogForm(r)
	if !ok {
		writeInvestigationLogError(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.cluster = cluster
	state := srv.getState(cluster)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	if !isActiveInvestigationTarget(scan, req.namespace, req.pod, issueType) {
		writeLocalAnalysisError(w, http.StatusNotFound, "finding_inactive", "active investigation target not found")
		return
	}
	if !srv.localAnalyses.acquire() {
		writeLocalAnalysisError(w, http.StatusTooManyRequests, "busy", "other local log analyses are already running")
		return
	}
	defer srv.localAnalyses.release()

	client, err := srv.kubeClientFor(cluster, nil)
	if err != nil {
		log.Printf("investigation local analysis: kube client: %v", err)
		writeLocalAnalysisError(w, http.StatusBadGateway, "cluster_unavailable", "cluster connection failed: "+strings.ToLower(liveClientFailureLabel(err)))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), srv.analysisTimeout)
	defer cancel()
	inv, err := srv.investigateLocalLogs(ctx, client, scan.ownershipIndex(), req)
	if err != nil {
		status, reason, message := localAnalysisFailure(err)
		if status >= http.StatusInternalServerError {
			log.Printf("investigation local analysis: %s/%s: %s", req.namespace, req.pod, unavailableReason(err))
		}
		writeLocalAnalysisError(w, status, reason, message)
		return
	}
	render := func(d combinedDiagnosis) *bufferedResponse {
		out := &bufferedResponse{ResponseWriter: w}
		view := srv.localView(cluster, inv.ev.pod, inv.identity, inv.ev, d, investigation.LogsRequested)
		if wantsIntelligencePanel(r) {
			writeIntelligencePanel(out, view, issueType, inv.ev, req.container)
			return out
		}
		out.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(out).Encode(view)
		return out
	}
	if r.Context().Err() != nil {
		return // nobody reads the answer, and another analysis may need the slot
	}
	out := render(inv.diagnosis)
	if expired(ctx) {
		// The analysis is complete but late, so it is not published.
		d, err := inv.withoutLogs()
		if err != nil {
			writeLocalAnalysisError(w, http.StatusGatewayTimeout, "timeout", "the analysis ran out of time")
			return
		}
		out = render(d)
	}
	out.flush("")
}

// expired reports that ctx is done or past its deadline, whether or not its
// timer has run yet.
func expired(ctx context.Context) bool {
	deadline, ok := ctx.Deadline()
	return ctx.Err() != nil || ok && !time.Now().Before(deadline)
}

// localAnalysisFailure maps a rejected analysis to a status, a reason code
// the page can explain, and a fixed message that echoes nothing from the
// request or the cluster.
func localAnalysisFailure(err error) (int, string, string) {
	conflicts := []struct {
		err    error
		reason string
	}{{errLocalPodReplaced, "pod_replaced"}, {errLocalWorkloadMismatch, "workload_changed"},
		{errLocalRunChanged, "run_changed"}, {errLocalCurrentNotRunning, "current_not_running"},
		{errLocalRunUnavailable, "run_unavailable"}}
	for _, c := range conflicts {
		if errors.Is(err, c.err) {
			return http.StatusConflict, c.reason, c.err.Error()
		}
	}
	switch {
	case errors.Is(err, errLocalContainerUnknown):
		return http.StatusNotFound, "container_not_found", errLocalContainerUnknown.Error()
	case errors.Is(err, investigation.ErrInvalidInput), errors.Is(err, investigation.ErrForeignCluster):
		return http.StatusUnprocessableEntity, "undiagnosable", "the collected evidence could not be diagnosed"
	case apierrors.IsNotFound(err):
		return http.StatusNotFound, "pod_not_found", "pod not found"
	case errors.Is(err, context.DeadlineExceeded), apierrors.IsTimeout(err):
		return http.StatusGatewayTimeout, "timeout", "pod lookup timed out"
	}
	return http.StatusBadGateway, "cluster_unavailable", "pod lookup failed: " + strings.ToLower(liveFailureLabel(err))
}

// writeLocalAnalysisError answers a rejected analysis with its reason code,
// which the Evidence page maps to its own explanation.
func writeLocalAnalysisError(w http.ResponseWriter, status int, reason, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message, "reason": reason})
}

// localLogForm reads the selection: exactly one of each field, validated as
// the log endpoints validate names. The container ID is the run's identity
// as the page reported it; it is compared, never used to read.
func localLogForm(r *http.Request) (localLogRequest, string, bool) {
	if err := r.ParseForm(); err != nil {
		return localLogRequest{}, "", false
	}
	fields := []string{"type", "ns", "pod", "pod_uid", "workload", "container", "run", "container_id"}
	for key, values := range r.PostForm {
		if !slices.Contains(fields, key) || len(values) != 1 {
			return localLogRequest{}, "", false
		}
	}
	f := r.PostForm.Get
	req := localLogRequest{namespace: f("ns"), pod: f("pod"), podUID: f("pod_uid"), workload: f("workload"),
		container: f("container"), containerID: f("container_id"), previous: f("run") == "previous"}
	switch {
	case len(r.PostForm) != len(fields) || !validInvestigationLogType(f("type")),
		len(validation.IsDNS1123Label(req.namespace)) > 0, len(validation.IsDNS1123Subdomain(req.pod)) > 0,
		len(validation.IsDNS1123Label(req.container)) > 0, f("run") != "current" && f("run") != "previous",
		!boundedToken(req.podUID, 64), !boundedToken(req.workload, 320), !boundedToken(req.containerID, 128):
		return localLogRequest{}, "", false
	}
	return req, f("type"), true
}

// boundedToken is a non-empty printable ASCII value without spaces.
func boundedToken(v string, limit int) bool {
	return v != "" && len(v) <= limit && !strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' })
}

// analysisSlots bounds the local analyses this process runs at once, for all
// clusters together: they share its CPU and memory, and each classifies up
// to maxLogRequests reads (docs/Log-Collection.md, Concurrency). A request
// beyond the bound is refused at once, never queued. The zero value is ready.
type analysisSlots struct{ active atomic.Int32 }

func (s *analysisSlots) acquire() bool {
	if s.active.Add(1) > maxLocalAnalyses {
		s.active.Add(-1)
		return false
	}
	return true
}

func (s *analysisSlots) release() { s.active.Add(-1) }
