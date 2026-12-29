package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestF14ReviewSignalTarget(t *testing.T) {
	for _, scenario := range []string{"stale", "missing UID", "replacement", "changed before refine", "cached replacement", "same pod"} {
		t.Run(scenario, func(t *testing.T) {
			scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
			key := pod.Namespace + "/" + pod.Name
			original := scan.aiPodEvidence.pods[key]
			original.uid = "original"
			if scenario == "missing UID" {
				original.uid = ""
			}
			scan.aiPodEvidence.pods[key] = original
			pod.UID = "original"
			if scenario == "replacement" {
				pod.UID = "replacement"
			}
			provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
			srv, reads, client := newAILogSignalsTestServer("prod", scan, db, provider, pod)
			sel := collectWarRoomAISelections(scan, "prod", db)[0].Selector
			preview := func() int {
				return aiFormPost(t, srv.handleAILogSignalsPreview, "/api/investigation/ai/log-signals/preview?cluster=prod",
					url.Values{"issue": {sel}}, "http://example.com").Code
			}
			if scenario == "stale" {
				setObservation(srv, "prod", time.Now().Add(-10*time.Minute))
				if code := preview(); code != 503 || len(client.Actions()) != 0 || reads.callCount() != 0 {
					t.Fatalf("stale status=%d api=%d reads=%d", code, len(client.Actions()), reads.callCount())
				}
				return
			}
			if scenario == "cached replacement" {
				rec := warRoomAIPost(t, srv.newMux(), "/api/warroom/ai-analysis?cluster=prod", sel, "http://example.com", true)
				if rec.Code != 200 {
					t.Fatalf("setup status %d", rec.Code)
				}
				srv.states["prod"].scan = &clusterScan{report: scan.report}
				pod.UID = "replacement"
				if err := client.Tracker().Update(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, pod, pod.Namespace); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "missing UID" || scenario == "replacement" || scenario == "cached replacement" {
				if code := preview(); (code != 409 && code != 410) || reads.callCount() != 0 {
					t.Fatalf("replacement status=%d reads=%d", code, reads.callCount())
				}
				return
			}
			id := requestPreview(t, srv, "prod", sel)
			want, calls := http.StatusOK, 1
			if scenario == "changed before refine" {
				original.uid = "replacement"
				scan.aiPodEvidence.pods[key] = original
				want, calls = http.StatusConflict, 0
			}
			rec := aiFormPost(t, srv.handleAIRefine, "/api/investigation/ai/refine?cluster=prod", refineForm(sel, id), "http://example.com")
			if rec.Code != want || provider.callCount() != calls {
				t.Fatalf("status=%d provider=%d", rec.Code, provider.callCount())
			}
		})
	}
}

func TestF14ReviewSignalsOnly(t *testing.T) {
	preview := buildLogSignalsPreview(map[logSignalCategory]int{logSignalPanic: 1}, 42)
	good, _ := logSignalsEvidenceItem(preview)
	for _, scenario := range []string{"details", "summary", "raw count", "category", "good"} {
		t.Run(scenario, func(t *testing.T) {
			item := good
			switch scenario {
			case "details":
				item.Details += "; arbitrary=SYNTHETIC_DETAIL"
			case "summary":
				item.Summary = "SYNTHETIC_DETAIL"
			case "raw count":
				p := preview
				p.RawLinesIncluded = 1
				item, _ = logSignalsEvidenceItem(p)
			case "category":
				p := preview
				p.Signals = []logSignalCount{{Category: "SYNTHETIC_DETAIL", Count: 1}}
				item, _ = logSignalsEvidenceItem(p)
			}
			provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
			scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
			srv, _, _ := newAILogSignalsTestServer("prod", scan, db, provider, pod)
			c, err := captureWarRoomAIEvidence(scan, "prod", db, collectWarRoomAISelections(scan, "prod", db)[0])
			if err != nil {
				t.Fatal(err)
			}
			c.Request.Evidence = append(c.Request.Evidence, item)
			submission, err := srv.prepareAI(c)
			if err == nil {
				_, err = srv.analyzeWithPolicy(t.Context(), submission, &submission.disclosure)
			}
			if scenario == "good" {
				if err != nil || provider.callCount() != 1 {
					t.Fatalf("valid signal rejected: %v", err)
				}
			} else if err != errAILogTransmissionBlocked || provider.callCount() != 0 {
				t.Fatal("malformed signal reached provider")
			}
		})
	}
}

func TestF14ReviewTightenedCache(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog("ERROR connection refused"))
	p := h.preview(t)
	if h.investigate(p.SnapshotID).Code != 200 {
		t.Fatal("generation failed")
	}
	entry, found := h.srv.aiRuntime.cache.latest("prod", h.selector)
	if !found || !h.srv.permitsCachedAI(entry) {
		t.Fatal("missing original cache")
	}
	for _, mode := range []aianalysis.LogTransmission{aianalysis.LogTransmissionSignals, aianalysis.LogTransmissionOff} {
		h.srv.logTransmission = mode
		data := h.srv.buildInvestigationAIPageData(h.srv.states["prod"].scan, "prod", h.selector, "")
		if h.srv.permitsCachedAI(entry) || data.Result != nil {
			t.Fatal("cached excerpt survived tightening")
		}
	}
}

func TestF14ReviewCachedEpisode(t *testing.T) {
	scan, db, pod := aiLogSignalsCrashFixture("prod", 4, true, false, 0)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv, reader, client := newAILogSignalsTestServer("prod", scan, db, provider, pod)
	selector := collectWarRoomAISelections(scan, "prod", db)[0].Selector
	aiLogSignalsSeedGeneratedEntry(t, srv, "prod", selector, scan, db)
	srv.states["prod"].scan = &clusterScan{report: scan.report}
	db.incidents["prod"][0].ReopenCount++
	rec := aiFormPost(t, srv.handleAILogSignalsPreview, "/api/investigation/ai/log-signals/preview?cluster=prod",
		url.Values{"issue": {selector}}, "http://example.com")
	if rec.Code != http.StatusConflict || len(client.Actions()) != 0 || reader.callCount() != 0 {
		t.Fatalf("obsolete episode status=%d api=%d reads=%d", rec.Code, len(client.Actions()), reader.callCount())
	}
}
