package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/kubernetes"
)

func setObservation(srv *server, cluster string, at time.Time) {
	state := srv.states[cluster]
	state.mu.Lock()
	state.observation.CompletedAt = at
	state.mu.Unlock()
}

func TestAIAnalysisIsBlockedServerSideWhileClusterIsNotReporting(t *testing.T) {
	scan, db := warRoomAICrashFixture("prod", 7)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, provider)
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	mux := srv.newMux()
	const analysis = "/api/warroom/ai-analysis?cluster=prod"

	if rec := warRoomAIPost(t, mux, analysis, selector, "http://example.com", true); rec.Code != http.StatusOK {
		t.Fatalf("setup: generation while reporting = %d %s", rec.Code, rec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("setup: provider calls = %d, want 1", provider.calls)
	}

	setObservation(srv, "prod", time.Now().Add(-10*time.Minute)) // the cluster goes stale

	for _, target := range []string{analysis, analysis + "&regenerate=1"} {
		rec := warRoomAIPost(t, mux, target, selector, "http://example.com", true)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), aiReasonClusterNotReporting) {
			t.Fatalf("%s while stale = %d %s, want a 503 %s refusal", target, rec.Code, rec.Body.String(), aiReasonClusterNotReporting)
		}
	}
	form := url.Values{"issue": {selector}, "preview_id": {"unused"}}
	rec := warRoomRefinePost(t, mux, "/api/investigation/ai/refine?cluster=prod", form)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), aiReasonClusterNotReporting) {
		t.Fatalf("refine while stale = %d %s", rec.Code, rec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("provider called %d times; no new call may be made while the cluster is stale", provider.calls)
	}

	setObservation(srv, "prod", time.Now()) // recovered
	if rec := warRoomAIPost(t, mux, analysis, selector, "http://example.com", true); rec.Code != http.StatusOK {
		t.Fatalf("analysis after recovery = %d %s, want it allowed again", rec.Code, rec.Body.String())
	}
}

func warRoomRefinePost(t *testing.T, handler http.Handler, target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Host = "example.com"
	request.SetBasicAuth("operator", "test-password")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestStaleAIAnalysisStaysVisibleAsHistoricalWithoutGenerationControls(t *testing.T) {
	scan, db := warRoomAICrashFixture("prod", 7)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, provider)
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	if rec := warRoomAIPost(t, srv.newMux(), "/api/warroom/ai-analysis?cluster=prod", selector, "http://example.com", true); rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	if page := srv.buildInvestigationAIPageData(scan, "prod", selector, ""); page.Status != "GENERATED" || !page.CanGenerate {
		t.Fatalf("setup: reporting page = %q canGenerate=%v", page.Status, page.CanGenerate)
	}

	setObservation(srv, "prod", time.Now().Add(-10*time.Minute))
	page := srv.buildInvestigationAIPageData(scan, "prod", selector, "")

	if page.Result == nil {
		t.Fatal("the earlier analysis must remain visible")
	}
	if page.Status != "STALE" || !strings.Contains(page.StaleReason, "Historical analysis") {
		t.Fatalf("status=%q reason=%q, want it identified as historical", page.Status, page.StaleReason)
	}
	if page.CanGenerate || page.Regenerate || page.CanInvestigateDeeper {
		t.Fatalf("generation controls must be withdrawn: %+v", page)
	}
	if page.GeneratedAt == "" || page.Provider == "" {
		t.Fatal("the historical result lost its provenance")
	}
}

func TestBlockedAIWithoutPriorAnalysisSaysWhy(t *testing.T) {
	scan, db := warRoomAICrashFixture("prod", 7)
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, &fakeWarRoomAIProvider{response: testWarRoomAIResponse()})
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	setObservation(srv, "prod", time.Now().Add(-10*time.Minute))

	page := srv.buildInvestigationAIPageData(scan, "prod", selector, "")

	if page.Result != nil || page.Status != "NOT_GENERATED" || page.CanGenerate || !strings.Contains(page.Message, "paused") {
		t.Fatalf("page = status %q canGenerate=%v message=%q", page.Status, page.CanGenerate, page.Message)
	}
}

func TestAIBlockIsPerCluster(t *testing.T) {
	srv := newServer([]string{"a", "b"}, nil, 0, false)
	srv.getState("a").scan, srv.getState("a").observation.CompletedAt = &clusterScan{}, time.Now()
	srv.getState("b").scan, srv.getState("b").observation.CompletedAt = &clusterScan{}, time.Now().Add(-time.Hour)
	if _, blocked := srv.aiClusterBlock("a"); blocked {
		t.Error("a reporting cluster must not be blocked by another cluster's outage")
	}
	if _, blocked := srv.aiClusterBlock("b"); !blocked {
		t.Error("a stale cluster must be blocked")
	}
}

// A failed live read does not make the cluster's scan stale: while acquisition
// is Reporting, analysis is built from the current informer snapshot, never
// from retained records. Live evidence that could not be collected is recorded
// as an explicit gap in the evidence, not invented and not silently dropped.
// Viewing a retained-only investigation starts no analysis by itself.
func TestLiveInvestigationFailureWhileReportingNeitherStartsNorFabricatesAI(t *testing.T) {
	scan, db := warRoomAICrashFixture("prod", 7)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv := newWarRoomAITestServer([]string{"prod"}, map[string]*clusterScan{"prod": scan}, db, provider)
	srv.incidentEvidenceEnabled = true
	srv.logsEnabled = true
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) {
		return nil, errors.New("synthetic client failure " + sensitiveDetail)
	}
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector

	// 1. The retained investigation page opens and initiates nothing.
	rec := httptest.NewRecorder()
	srv.handleInvestigationPage(rec, httptest.NewRequest(http.MethodGet, "/investigate?pod=payments-0&ns=payments&type=crash_loop&cluster=prod", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `data-live-unavailable="true"`) {
		t.Fatalf("setup: expected the retained page, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "Cluster status:") {
		t.Error("a Reporting cluster must not be described as degraded")
	}
	if provider.calls != 0 {
		t.Fatalf("provider called %d times by viewing a retained investigation", provider.calls)
	}
	if av, blocked := srv.aiClusterBlock("prod"); blocked {
		t.Fatalf("one failed live read blocked the cluster: %+v", av)
	}

	// 2. Explicit generation proceeds from the current snapshot, with the
	// missing live evidence marked as a gap.
	if rec := warRoomAIPost(t, srv.newMux(), "/api/warroom/ai-analysis?cluster=prod", selector, "http://example.com", true); rec.Code != http.StatusOK {
		t.Fatalf("generation = %d %s", rec.Code, rec.Body.String())
	}
	if provider.calls != 1 {
		t.Fatalf("provider calls = %d, want 1", provider.calls)
	}
	var gap bool
	for _, item := range provider.requests[0].Evidence {
		if item.Summary == "Live pod" && strings.Contains(item.Details, "source_unavailable=read_failed") {
			gap = true
		}
		if strings.Contains(item.Details, "sensitive-host") || strings.Contains(item.Details, "synthetic client failure") {
			t.Errorf("evidence leaks the raw error: %q", item.Details)
		}
	}
	if !gap {
		t.Fatalf("evidence omits the explicit live-read gap: %+v", provider.requests[0].Evidence)
	}
}
