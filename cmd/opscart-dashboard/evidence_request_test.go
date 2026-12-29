package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

func (*fakeWarRoomAIProvider) Preview(req aianalysis.AnalysisRequest) (aianalysis.RequestPreview, error) {
	body, err := json.Marshal(req)
	return aianalysis.RequestPreview{Body: string(body), Summary: "Test provider"}, err
}

func previewProvider(t *testing.T, base, model string) aianalysis.AIProvider {
	t.Helper()
	p, err := aianalysis.NewAIProvider(aianalysis.Config{
		Enabled: true, Provider: aianalysis.ProviderOpenAI, APIKey: "FAKE-API-KEY-NEVER-DISPLAY",
		AllowLoopbackHTTP: true,
		Model:             model, BaseURL: base, Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEvidencePreviewFullRequest(t *testing.T) {
	for _, mode := range []string{"scan", "incident"} {
		t.Run(mode, func(t *testing.T) {
			captured := make(chan string, 2)
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				captured <- string(body)
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer sink.Close()
			h := newEvidenceHarness(t, stampedLog("ERROR dispatch failed password=FAKE-PASSWORD"))
			h.srv.incidentEvidenceEnabled = mode == "incident"
			h.srv.aiProvider = previewProvider(t, sink.URL+"/PRIVATE-PATH", "fixture-model")
			p := h.preview(t)
			d := p.Disclosure
			if len(captured) != 0 || d.Destination != sink.URL || d.Provider != "openai" || d.Model != "fixture-model" {
				t.Fatal("incorrect destination or preview made a provider call")
			}
			if mode == "scan" && (len(h.client.Actions()) != 0 || h.reads != 0) {
				t.Fatal("scan preview did live I/O")
			}
			page := h.get("/investigate?tab=ai&cluster=prod&issue=" + h.selector + "&snapshot=" + p.SnapshotID)
			rendered := page.Body.String()
			if !strings.Contains(rendered, "unencrypted loopback HTTP") {
				t.Error("local development transport warning missing from preview")
			}
			if !strings.Contains(rendered, "fixture-model") || !strings.Contains(rendered, "first_detected") {
				t.Error("missing request on server-rendered preview")
			}
			encoded, _ := json.Marshal(p)
			for _, secret := range []string{"FAKE-API-KEY", "FAKE-PASSWORD", "PRIVATE-PATH"} {
				if strings.Contains(string(encoded), secret) || strings.Contains(rendered, secret) {
					t.Error("sensitive preview data")
				}
			}
			for _, field := range []string{"instructions", "input", "model", "first_detected", "reopen_count", "resource_name"} {
				if !strings.Contains(d.Body, field) {
					t.Errorf("missing %s", field)
				}
			}
			h.investigate(p.SnapshotID)
			select {
			case body := <-captured:
				if body != d.Body {
					t.Error("preview and transmitted JSON differ")
				}
			default:
				t.Fatal("missing provider call")
			}
			if len(captured) != 0 {
				t.Error("duplicate call")
			}
		})
	}
}

func TestEvidencePreviewConfigurationDrift(t *testing.T) {
	for _, change := range []string{"path", "model", "mode"} {
		t.Run(change, func(t *testing.T) {
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Error("unexpected transmission")
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer sink.Close()
			h := newEvidenceHarness(t, "")
			h.srv.aiProvider = previewProvider(t, sink.URL, "fixture")
			p := h.preview(t)
			switch change {
			case "path":
				h.srv.aiProvider = previewProvider(t, sink.URL+"/other", "fixture")
			case "model":
				h.srv.aiProvider = previewProvider(t, sink.URL, "different")
			case "mode":
				h.srv.incidentEvidenceEnabled = false
			}
			if rec := h.investigate(p.SnapshotID); rec.Code != http.StatusConflict {
				t.Errorf("status %d", rec.Code)
			}
		})
	}
}

func TestEvidencePreviewScanRejectsLogSelection(t *testing.T) {
	h := newEvidenceHarness(t, "")
	h.srv.incidentEvidenceEnabled = false
	fields := url.Values{"issue": {h.selector}, "run": {"current"}}
	rec := h.post("/api/warroom/ai-evidence-preview", fields)
	if rec.Code != http.StatusBadRequest || len(h.client.Actions()) != 0 {
		t.Fatal("unexpected scan-only log access")
	}
}

// approvedInvestigation exercises both authenticated requests through the mux.
func approvedInvestigation(t *testing.T, handler http.Handler, target, selector string) *httptest.ResponseRecorder {
	t.Helper()
	post := func(endpoint string, form url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		request.SetBasicAuth("operator", "test-password")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, request)
		return rec
	}
	form := url.Values{"issue": {selector}}
	preview := post(strings.Replace(target, "ai-analysis", "ai-evidence-preview", 1), form)
	var result evidencePreviewResponse
	if preview.Code != 200 || json.Unmarshal(preview.Body.Bytes(), &result) != nil || result.SnapshotID == "" {
		t.Fatalf("preview failed: %d %s", preview.Code, preview.Body.String())
	}
	form.Set("snapshot", result.SnapshotID)
	return post(target, form)
}
