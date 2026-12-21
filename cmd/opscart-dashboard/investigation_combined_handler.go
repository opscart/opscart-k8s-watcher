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
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const (
	localAnalysisPath       = "/api/investigation/local-analysis"
	localAnalysisTimeout    = 10 * time.Second
	localAnalysisMaxForm    = 4 << 10
	localAnalysesPerCluster = 2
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
// nothing and returns no log content. Each cluster runs at most
// localAnalysesPerCluster analyses at once.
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
	if !srv.localAnalyses.acquire(cluster) {
		writeLocalAnalysisError(w, http.StatusTooManyRequests, "busy", "local log analyses are already running for this cluster")
		return
	}
	defer srv.localAnalyses.release(cluster)

	client, err := srv.kubeClientFor(cluster, nil)
	if err != nil {
		log.Printf("investigation local analysis: kube client: %v", err)
		writeLocalAnalysisError(w, http.StatusBadGateway, "cluster_unavailable", "cluster connection failed: "+strings.ToLower(liveClientFailureLabel(err)))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), localAnalysisTimeout)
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
	view := srv.localView(cluster, inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, investigation.LogsRequested)
	if wantsIntelligencePanel(r) {
		writeIntelligencePanel(w, view, issueType, inv.ev, req.container)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(view)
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

// analysisSlots bounds concurrent local analyses per cluster, so repeated
// requests cannot create unbounded work. The zero value is ready; clusters
// are the configured ones, so the map stays bounded.
type analysisSlots struct {
	mu     sync.Mutex
	active map[string]int
}

func (s *analysisSlots) acquire(cluster string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.active = map[string]int{}
	}
	if s.active[cluster] >= localAnalysesPerCluster {
		return false
	}
	s.active[cluster]++
	return true
}

func (s *analysisSlots) release(cluster string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[cluster]--; s.active[cluster] <= 0 {
		delete(s.active, cluster)
	}
}
