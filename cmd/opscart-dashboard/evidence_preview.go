package main

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"k8s.io/apimachinery/pkg/util/validation"
)

type evidencePreviewItem struct {
	Index   int    `json:"index"` // the citation number the finding will use
	Type    string `json:"type"`
	Summary string `json:"summary"`
	// Heading is the readable form of Summary for display; the provider
	// request carries Summary unchanged.
	Heading string `json:"heading"`
	Details string `json:"details"`
}

type evidencePreviewResponse struct {
	Disclosure aianalysis.RequestPreview `json:"disclosure"`
	SnapshotID string                    `json:"snapshot_id"`
	CapturedAt string                    `json:"captured_at"`
	// Container and Run echo the operator's selection the evidence was collected for.
	Container string                `json:"container,omitempty"`
	Run       string                `json:"run,omitempty"`
	Items     []evidencePreviewItem `json:"items"`
	Review    evidenceReview        `json:"review"`
}

func evidencePreviewEndpoint(cluster string) string {
	values := url.Values{}
	if cluster != "" {
		values.Set("cluster", cluster)
	}
	if encoded := values.Encode(); encoded != "" {
		return "/api/warroom/ai-evidence-preview?" + encoded
	}
	return "/api/warroom/ai-evidence-preview"
}

// handleEvidencePreview collects and sanitizes exactly the evidence Investigate would
// send, keeps it as one snapshot, and returns it for the operator to read. It makes
// no AI provider call. Investigate may submit the snapshot id to send this evidence
// unchanged. Only structured generation can skip the preview.
func (srv *server) handleEvidencePreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWarRoomAIError(w, http.StatusMethodNotAllowed, "use POST to preview evidence")
		return
	}
	if !sameOriginWarRoomAIRequest(r) {
		writeWarRoomAIError(w, http.StatusForbidden, "cross-origin request rejected")
		return
	}
	if srv.aiProvider == nil || srv.aiRuntime == nil {
		writeWarRoomAIError(w, http.StatusServiceUnavailable, "evidence preview is unavailable")
		return
	}
	cluster, ok := srv.warRoomCluster(r)
	if !ok {
		writeWarRoomAIError(w, http.StatusBadRequest, "unknown cluster")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/x-www-form-urlencoded" {
		writeWarRoomAIError(w, http.StatusUnsupportedMediaType, "use application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, warRoomAIMaxFormBytes)
	focus, selector, ok := evidencePreviewForm(r)
	if !ok {
		writeWarRoomAIError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if !srv.incidentEvidenceEnabled && (focus.Container != "" || focus.Run != "") {
		writeWarRoomAIError(w, http.StatusBadRequest, "scan previews do not accept log selections")
		return
	}

	if (focus.Container != "" || focus.Run != "") && !srv.permitsLogExcerpts() {
		writeWarRoomAIError(w, http.StatusForbidden, errAILogTransmissionBlocked.Error())
		return
	}
	if !srv.requireReportingClusterForAI(w, cluster) {
		return
	}
	state := srv.getState(cluster)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	selection, err := findWarRoomAISelection(scan, cluster, srv.db, selector)
	if err != nil {
		writeWarRoomAIError(w, http.StatusNotFound, "selected issue is not active")
		return
	}
	capture, err := captureWarRoomAIEvidence(scan, cluster, srv.db, selection)
	if err != nil {
		writeWarRoomAIError(w, http.StatusUnprocessableEntity, warRoomAIUnavailableMessage(err))
		return
	}
	var collected []aianalysis.EvidenceItem
	if srv.incidentEvidenceEnabled {
		// Only the AI preview opts into episode-scoped identifier aliases.
		// Configuring a provider must never change other evidence collection.
		policy := srv.investigationPolicy(capture)
		collected = srv.collectEvidence(r.Context(), cluster, scan, capture, focus, policy.failureContext, &err)
	}
	switch {
	case errors.Is(err, errFocusContainerUnknown):
		writeWarRoomAIError(w, http.StatusNotFound, "container not found")
		return
	case errors.Is(err, errFocusContainerExcluded):
		writeWarRoomAIErrorWithReason(w, http.StatusForbidden, "container_excluded",
			"Logs of this infrastructure container are not shared with an AI provider. You can still load them here.")
		return
	case errors.Is(err, errFocusRunUnavailable):
		writeWarRoomAIError(w, http.StatusConflict, "previous logs are unavailable for this container")
		return
	case errors.Is(err, errAnalysesBusy):
		writeWarRoomAIErrorWithReason(w, http.StatusTooManyRequests, "analysis_busy", "Other log analyses are already running. Try again in a moment.")
		return
	}
	base := capture.Request
	if srv.incidentEvidenceEnabled {
		capture, err = incidentCapture(capture, collected)
		if err != nil {
			writeWarRoomAIError(w, http.StatusUnprocessableEntity, warRoomAIUnavailableMessage(err))
			return
		}
	}
	submission, err := srv.prepareAI(capture)
	if err != nil {
		writeWarRoomAIError(w, http.StatusUnprocessableEntity, "provider request cannot be previewed")
		return
	}
	snapshot := &evidenceSnapshot{cluster: cluster, selector: selector, baseRequest: base, podUID: previewPodUID(scan, capture), focus: focus, hash: capture.Hash, submission: submission}
	srv.evidenceSnapshots().put(snapshot)
	shown := newPreviewedEvidence(snapshot)
	writeEvidencePreview(w, evidencePreviewResponse{SnapshotID: shown.ID, CapturedAt: shown.CapturedAt, Container: shown.Container, Run: shown.Run, Disclosure: shown.Disclosure, Items: shown.Items,
		Review: newEvidenceReview(shown.Items, shown.Disclosure, focus, srv.reviewPolicy())})
}

func writeEvidencePreview(w http.ResponseWriter, response evidencePreviewResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(response)
}

// evidencePreviewForm reads the issue and the optional container and run selection.
// The same container-name validation as the log endpoints applies.
func evidencePreviewForm(r *http.Request) (investigationFocus, string, bool) {
	if err := r.ParseForm(); err != nil {
		return investigationFocus{}, "", false
	}
	for key, values := range r.PostForm {
		if (key != "issue" && key != "container" && key != "run") || len(values) != 1 {
			return investigationFocus{}, "", false
		}
	}
	focus := investigationFocus{Container: r.PostForm.Get("container"), Run: r.PostForm.Get("run")}
	if r.PostForm.Get("issue") == "" ||
		(focus.Container != "" && len(validation.IsDNS1123Label(focus.Container)) > 0) ||
		(focus.Run != "" && focus.Run != "current" && focus.Run != "previous") {
		return investigationFocus{}, "", false
	}
	return focus, r.PostForm.Get("issue"), true
}

// previewedEvidence is a snapshot rendered on the AI Analysis page.
type previewedEvidence struct {
	Disclosure                     aianalysis.RequestPreview
	ID, CapturedAt, Container, Run string
	Items                          []evidencePreviewItem
	Mode                           aianalysis.DisclosureMode // the request was made in
	// Attempted: an earlier Investigate submitted this snapshot; delivery is
	// unconfirmed unless Responded: the provider endpoint answered that attempt.
	Attempted, Responded bool
}

func newPreviewedEvidence(snapshot *evidenceSnapshot) *previewedEvidence {
	shown := &previewedEvidence{
		ID: snapshot.id, CapturedAt: snapshot.captured.UTC().Format(time.RFC3339),
		Container: snapshot.focus.Container, Run: snapshot.focus.Run, Disclosure: snapshot.submission.disclosure,
		Mode:      snapshot.submission.policy.disclosure,
		Attempted: snapshot.attempted.Load(), Responded: snapshot.responded.Load(),
	}
	for i, item := range snapshot.submission.request.Evidence {
		shown.Items = append(shown.Items, evidencePreviewItem{Index: i + 1, Type: string(item.Type), Summary: item.Summary, Heading: evidenceHeading(item), Details: item.Details})
	}
	return shown
}
