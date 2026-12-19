package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

func TestLogTransmissionPolicy(t *testing.T) {
	for _, tc := range []struct {
		mode    aianalysis.LogTransmission
		kind    aianalysis.EvidenceType
		allowed bool
	}{
		{aianalysis.LogTransmissionOff, aianalysis.EvidenceObservation, true},
		{aianalysis.LogTransmissionOff, aianalysis.EvidenceLogSignals, false},
		{aianalysis.LogTransmissionOff, aianalysis.EvidenceLogExcerpt, false},
		{aianalysis.LogTransmissionSignals, aianalysis.EvidenceLogSignals, true},
		{aianalysis.LogTransmissionSignals, aianalysis.EvidenceLogExcerpt, false},
		{aianalysis.LogTransmissionExcerpts, aianalysis.EvidenceLogSignals, true},
		{aianalysis.LogTransmissionExcerpts, aianalysis.EvidenceLogExcerpt, true},
	} {
		srv := &server{logsEnabled: true, incidentEvidenceEnabled: true, logTransmission: tc.mode}
		request := aianalysis.AnalysisRequest{IncidentInvestigation: tc.kind != aianalysis.EvidenceLogSignals, Evidence: []aianalysis.EvidenceItem{{Type: tc.kind, Summary: "synthetic", Details: "SYNTHETIC_DIAGNOSTIC"}}}
		if tc.kind == aianalysis.EvidenceLogSignals {
			request.Evidence[0], _ = logSignalsEvidenceItem(buildLogSignalsPreview(map[logSignalCategory]int{logSignalPanic: 1}, 42))
		}
		if got := srv.permitsAIRequest(request); got != tc.allowed {
			t.Errorf("mode=%q kind=%q: allowed=%t, want %t", tc.mode, tc.kind, got, tc.allowed)
		}
	}
	for _, mode := range []aianalysis.LogTransmission{aianalysis.LogTransmissionOff, aianalysis.LogTransmissionSignals, aianalysis.LogTransmissionExcerpts} {
		srv := &server{logTransmission: mode}
		for _, kind := range []aianalysis.EvidenceType{aianalysis.EvidenceLogSignals, aianalysis.EvidenceLogExcerpt} {
			if srv.permitsAIRequest(aianalysis.AnalysisRequest{Evidence: []aianalysis.EvidenceItem{{Type: kind}}}) {
				t.Errorf("disabled viewer transmitted %q", kind)
			}
		}
	}
}

func TestOutboundPolicyRejectsTypedAndDerivedEvidence(t *testing.T) {
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := &server{aiProvider: provider, logsEnabled: true}
	for _, item := range []aianalysis.EvidenceItem{
		{Type: aianalysis.EvidenceLogSignals, Summary: "signals", Details: "panic=2"},
		{Type: aianalysis.EvidenceLogExcerpt, Summary: "excerpt", Details: "SYNTHETIC_LOG_DIAGNOSTIC"},
		{Type: aianalysis.EvidenceObservation, Summary: "Synthetic observation", Details: "SYNTHETIC_LOG_DIAGNOSTIC", ContainerOutput: true},
		{Type: aianalysis.EvidenceObservation, Summary: "Container log availability", Details: "observed=empty_log_stream"},
	} {
		_, err := srv.analyzeWithPolicy(context.Background(), aianalysis.AnalysisRequest{Evidence: []aianalysis.EvidenceItem{item}})
		if err != errAILogTransmissionBlocked || provider.calls != 0 {
			t.Fatalf("item=%+v err=%v calls=%d", item, err, provider.calls)
		}
	}
}

func TestExcerptPreviewCannotReplayAfterTightening(t *testing.T) {
	h := newEvidenceHarness(t, "2026-09-15T00:00:00Z ERROR SYNTHETIC_DIAGNOSTIC\n")
	preview := h.preview(t)
	if h.reads != 1 {
		t.Fatalf("preview reads=%d", h.reads)
	}
	h.srv.logTransmission = aianalysis.LogTransmissionOff
	response := h.investigate(preview.SnapshotID)
	if response.Code != http.StatusConflict || h.reads != 1 || h.provider.calls != 0 {
		t.Fatalf("replay status=%d reads=%d calls=%d", response.Code, h.reads, h.provider.calls)
	}
}

func TestExcerptRequiresIncidentEvidence(t *testing.T) {
	srv := &server{logsEnabled: true, logTransmission: aianalysis.LogTransmissionExcerpts}
	request := aianalysis.AnalysisRequest{IncidentInvestigation: true, Evidence: []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceLogExcerpt, Summary: "synthetic", Details: "SYNTHETIC_DIAGNOSTIC"}}}
	if srv.permitsAIRequest(request) {
		t.Fatal("excerpt setting alone permitted transmission")
	}
}

func TestOffKeepsLocalLogsAndNonLogAI(t *testing.T) {
	for _, mode := range []aianalysis.LogTransmission{"", aianalysis.LogTransmissionOff} {
		h := newEvidenceHarness(t, "2026-09-15T00:00:00Z SYNTHETIC_LOG_DIAGNOSTIC\n")
		h.srv.logTransmission = mode
		viewer := h.get("/api/investigation/logs?cluster=prod&ns=payments&pod=payments-0&type=crash_loop&container=app&previous=true")
		if viewer.Code != http.StatusOK || !strings.Contains(viewer.Body.String(), "SYNTHETIC_LOG_DIAGNOSTIC") {
			t.Fatalf("local viewer: %d %s", viewer.Code, viewer.Body.String())
		}
		reads := h.reads
		preview := h.preview(t)
		if h.reads != reads {
			t.Fatal("AI preview read logs")
		}
		if response := h.investigate(preview.SnapshotID); response.Code != http.StatusOK {
			t.Fatalf("non-log investigation: %d %s", response.Code, response.Body.String())
		}
		if h.reads != reads || h.provider.calls != 1 {
			t.Fatalf("reads=%d provider calls=%d", h.reads, h.provider.calls)
		}
		body, err := json.Marshal(h.provider.requests[0])
		if err != nil || strings.Contains(string(body), "SYNTHETIC_LOG_DIAGNOSTIC") || strings.Contains(string(body), "Container log availability") {
			t.Fatalf("provider body contains log evidence: %s (%v)", body, err)
		}
		selection := url.Values{"issue": {h.selector}}
		blocked := h.post("/api/investigation/ai/log-signals/preview", selection)
		if blocked.Code != http.StatusForbidden || h.reads != reads || h.provider.calls != 1 {
			t.Fatalf("signal preview: status=%d reads=%d calls=%d", blocked.Code, h.reads, h.provider.calls)
		}
		selection.Set("log_transmission", "excerpts")
		crafted := h.post("/api/warroom/ai-evidence-preview", selection)
		if crafted.Code != http.StatusBadRequest || h.reads != reads || h.provider.calls != 1 {
			t.Fatalf("crafted override: status=%d reads=%d calls=%d", crafted.Code, h.reads, h.provider.calls)
		}
	}
}
