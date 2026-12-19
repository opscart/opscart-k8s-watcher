package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// evidenceHarness serves the real dashboard mux over a crash-looping pod whose log
// reads are controlled by the test. The fake AI provider records every request.
type evidenceHarness struct {
	srv      *server
	mux      http.Handler
	provider *fakeWarRoomAIProvider
	client   *fake.Clientset
	selector string
	log      string // what the next pod log read returns
	reads    int
	options  []corev1.PodLogOptions // every log read, in order
	// readLog, when set, chooses the log per read (by container and run).
	readLog func(*corev1.PodLogOptions) string
}

func newEvidenceHarness(t *testing.T, initialLog string) *evidenceHarness {
	t.Helper()
	scan, db, pod := aiLogSignalsCrashFixture("prod", 1, true, false, 0)
	return newEvidenceHarnessFor(t, scan, db, pod, initialLog)
}

func newEvidenceHarnessFor(t *testing.T, scan *clusterScan, db warRoomAITestStore, pod *corev1.Pod, initialLog string) *evidenceHarness {
	t.Helper()
	h := &evidenceHarness{provider: &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}, log: initialLog}
	h.srv, _, h.client = newAILogSignalsTestServer("prod", scan, db, h.provider, pod)
	h.srv.incidentEvidenceEnabled = true
	h.srv.logTransmission = aianalysis.LogTransmissionExcerpts
	h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, opts *corev1.PodLogOptions) ([]byte, error) {
		h.reads++
		h.options = append(h.options, *opts)
		if h.readLog != nil {
			return []byte(h.readLog(opts)), nil
		}
		return []byte(h.log), nil
	}
	h.selector = collectWarRoomAISelections(scan, "prod", db)[0].Selector
	h.mux = h.srv.newMux()
	return h
}

func (h *evidenceHarness) get(target string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.SetBasicAuth("operator", "test-password")
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, request)
	return recorder
}

func (h *evidenceHarness) post(path string, fields url.Values) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path+"?cluster=prod", strings.NewReader(fields.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.SetBasicAuth("operator", "test-password")
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, request)
	return recorder
}

func (h *evidenceHarness) preview(t *testing.T) evidencePreviewResponse {
	t.Helper()
	return h.previewFor(t, url.Values{"issue": {h.selector}})
}

func (h *evidenceHarness) previewFor(t *testing.T, fields url.Values) evidencePreviewResponse {
	t.Helper()
	recorder := h.post("/api/warroom/ai-evidence-preview", fields)
	if recorder.Code != http.StatusOK {
		t.Fatalf("preview status %d: %s", recorder.Code, recorder.Body.String())
	}
	var response evidencePreviewResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func (h *evidenceHarness) investigate(snapshot string) *httptest.ResponseRecorder {
	fields := url.Values{"issue": {h.selector}}
	if snapshot != "" {
		fields.Set("snapshot", snapshot)
	}
	return h.post("/api/warroom/ai-analysis", fields)
}

func evidenceDetails(items []aianalysis.EvidenceItem) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = string(item.Type) + "|" + item.Summary + "|" + item.Details
	}
	return out
}

func previewDetails(items []evidencePreviewItem) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = item.Type + "|" + item.Summary + "|" + item.Details
	}
	return out
}

const (
	javaSenderFailure = `ERROR o.example.app.Dispatcher : Notification dispatch failed
org.example.messaging.DispatchException: Unable to send notification through NotificationSender.dispatch to destination 'queue-placeholder-7f3a' password=FAKE-PW-0001
	at org.example.messaging.NotificationSender.dispatch(NotificationSender.java:58)
	at org.example.app.Dispatcher.run(Dispatcher.java:21)
Caused by: org.example.broker.DestinationNotFoundException: Destination 'queue-placeholder-7f3a' does not exist on broker.example.test:5672 (Authorization: Bearer FAKE.TOKEN.0002, api_key=FAKE-KEY-0003)
	at org.example.broker.Client.resolve(Client.java:210)
`
	pythonTypeError = `Traceback (most recent call last):
  File "/srv/app/worker.py", line 31, in handle
    total = base_price + quantity
            ~~~~~~~~~~~^~~~~~~~~~
TypeError: unsupported operand type(s) for +: 'float' and 'str' (token=FAKE-TOKEN-0004)
`
)

// stampedLog gives every physical line a Kubernetes timestamp, as a log read does.
func stampedLog(raw string) string {
	return stamped(strings.Split(strings.TrimRight(raw, "\n"), "\n")...)
}

func TestEvidencePreviewIsExactlyWhatTheProviderReceives(t *testing.T) {
	for _, tc := range []struct {
		name, log string
		present   []string
		absent    []string
	}{
		{"java sender failure", javaSenderFailure, []string{
			"Unable to send notification through NotificationSender.dispatch to destination 'queue-placeholder-7f3a'",
			"at org.example.messaging.NotificationSender.dispatch(NotificationSender.java:58)",
			"Destination 'queue-placeholder-7f3a' does not exist on broker.example.test:5672",
			"at org.example.broker.Client.resolve(Client.java:210)",
		}, []string{"FAKE-PW-0001", "FAKE.TOKEN.0002", "FAKE-KEY-0003"}},
		{"python type error", pythonTypeError, []string{
			`File "worker.py", line 31, in handle`,
			"total = base_price + quantity",
			"TypeError: unsupported operand type(s) for +: 'float' and 'str'",
		}, []string{"FAKE-TOKEN-0004", "/srv/app"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newEvidenceHarness(t, stampedLog(tc.log))
			preview := h.preview(t)
			if h.provider.calls != 0 {
				t.Fatalf("preview made %d provider calls", h.provider.calls)
			}
			if recorder := h.investigate(preview.SnapshotID); recorder.Code != http.StatusOK || h.provider.calls != 1 {
				t.Fatalf("investigate status %d, provider calls %d: %s", recorder.Code, h.provider.calls, recorder.Body.String())
			}
			sent := h.provider.requests[0]
			if !sent.IncidentInvestigation {
				t.Fatal("snapshot was not sent as an incident investigation")
			}
			got, want := strings.Join(evidenceDetails(sent.Evidence), "\n"), strings.Join(previewDetails(preview.Items), "\n")
			if got != want {
				t.Fatalf("the provider received different evidence than the preview showed:\nprovider: %s\npreview:  %s", got, want)
			}
			for i, item := range preview.Items {
				if item.Index != i+1 {
					t.Errorf("item %d has citation index %d", i, item.Index)
				}
			}
			excerpt := ""
			for _, item := range sent.Evidence {
				if item.Type == aianalysis.EvidenceLogExcerpt {
					excerpt = item.Details
				}
			}
			for _, want := range tc.present {
				if !strings.Contains(excerpt, want) {
					t.Errorf("excerpt lacks %q:\n%s", want, excerpt)
				}
			}
			encoded, _ := json.Marshal(sent)
			for _, leaked := range tc.absent {
				if strings.Contains(string(encoded), leaked) || strings.Contains(got, leaked) {
					t.Errorf("%q reached the provider or the preview", leaked)
				}
			}
			if h.reads != 1 {
				t.Errorf("pod log was read %d times; the preview and Investigate must share one read", h.reads)
			}
		})
	}
}

func TestInvestigateSendsThePreviewedRunAfterARestart(t *testing.T) {
	const before = "ERROR operation=load_catalog direction=outbound dependency=catalog status=404"
	const after = "ERROR operation=load_orders direction=outbound dependency=orders status=503"
	h := newEvidenceHarness(t, stampedLog(before))
	preview := h.preview(t)

	// The container restarts and its log changes between the preview and Investigate.
	pod, err := h.client.CoreV1().Pods("payments").Get(context.Background(), "payments-0", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod.Status.ContainerStatuses[0].RestartCount = 2
	if _, err := h.client.CoreV1().Pods("payments").Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	h.log = stampedLog(after)

	if recorder := h.investigate(preview.SnapshotID); recorder.Code != http.StatusOK {
		t.Fatalf("investigate: %d %s", recorder.Code, recorder.Body.String())
	}
	encoded, _ := json.Marshal(h.provider.requests[0].Evidence)
	if !strings.Contains(string(encoded), "load_catalog") || !strings.Contains(string(encoded), "observed_restart_count=1") {
		t.Errorf("the previewed run was not sent: %s", encoded)
	}
	if strings.Contains(string(encoded), "load_orders") || strings.Contains(string(encoded), "observed_restart_count=2") {
		t.Errorf("a different run was substituted: %s", encoded)
	}
	if h.reads != 1 {
		t.Errorf("Investigate re-read the pod log (%d reads)", h.reads)
	}

	// One click without a preview still collects the current run.
	h2 := newEvidenceHarness(t, stampedLog(before))
	if recorder := h2.investigate(""); recorder.Code != http.StatusOK || h2.provider.calls != 1 || h2.reads != 1 {
		t.Fatalf("one-click investigate: %d, calls=%d reads=%d", recorder.Code, h2.provider.calls, h2.reads)
	}
	if encoded, _ := json.Marshal(h2.provider.requests[0].Evidence); !strings.Contains(string(encoded), "load_catalog") {
		t.Errorf("one-click evidence lacks the failure: %s", encoded)
	}
}

func TestInvestigateRefusesAnUnknownOrForeignSnapshot(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog(javaSenderFailure))
	preview := h.preview(t)
	for name, snapshot := range map[string]string{"unknown id": "0123456789abcdef0123456789abcdef", "expired": ""} {
		if name == "expired" {
			h.srv.evidenceSnapshots().mu.Lock()
			for _, stored := range h.srv.evidenceSnapshots().items {
				stored.captured = stored.captured.Add(-2 * evidenceSnapshotTTL)
			}
			h.srv.evidenceSnapshots().mu.Unlock()
			snapshot = preview.SnapshotID
		}
		recorder := h.investigate(snapshot)
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "evidence_preview_expired") {
			t.Errorf("%s: status %d: %s", name, recorder.Code, recorder.Body.String())
		}
	}
	if h.provider.calls != 0 || h.reads != 1 {
		t.Errorf("a missing snapshot must not fall back to another run: provider calls %d, reads %d", h.provider.calls, h.reads)
	}
}

func TestEvidencePreviewRequiresAnOptedInProvider(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog(javaSenderFailure))
	h.srv.incidentEvidenceEnabled = false
	provider := h.srv.aiProvider
	h.srv.aiProvider = nil
	if recorder := h.post("/api/warroom/ai-evidence-preview", url.Values{"issue": {h.selector}}); recorder.Code != http.StatusServiceUnavailable {
		t.Errorf("preview status %d without a provider", recorder.Code)
	}
	h.srv.aiProvider = provider
	rec := h.investigate("0123456789abcdef0123456789abcdef")
	if rec.Code != http.StatusConflict || h.provider.calls != 0 {
		t.Errorf("unknown scan snapshot accepted: %d", rec.Code)
	}
	cross := httptest.NewRequest(http.MethodPost, "/api/warroom/ai-evidence-preview?cluster=prod", strings.NewReader(url.Values{"issue": {h.selector}}.Encode()))
	cross.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cross.Header.Set("Origin", "http://attacker.example")
	cross.SetBasicAuth("operator", "test-password")
	h.srv.incidentEvidenceEnabled = true
	recorder := httptest.NewRecorder()
	h.mux.ServeHTTP(recorder, cross)
	if recorder.Code != http.StatusForbidden {
		t.Errorf("cross-origin preview status %d", recorder.Code)
	}
}

// A PEM-delimited region is excluded from the whole read, and the diagnostic after
// its closing delimiter is kept.
func TestEvidencePreviewExcludesPEMRegionAndKeepsTheFailureAfterIt(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog(strings.Join([]string{
		"-----BEGIN PRIVATE KEY-----",
		"org.example.InsideException: inside SEED-PEM-MESSAGE status code: 701; description: INSIDE_ERROR_SEED_SYMBOL",
		"-----END PRIVATE KEY-----",
		"org.example.OutsideException: outside failure reaching broker.example.test:5672",
		"\tat org.example.Outside.run(Outside.java:7)",
	}, "\n")))
	preview := h.preview(t)
	// A random hexadecimal snapshot ID can contain the synthetic status code 701.
	preview.SnapshotID = ""
	encoded, _ := json.Marshal(preview)
	for _, leaked := range []string{"SEED-PEM-MESSAGE", "InsideException", "INSIDE_ERROR_SEED_SYMBOL", "701"} {
		if strings.Contains(string(encoded), leaked) {
			t.Errorf("%q from inside the key region reached the preview", leaked)
		}
	}
	if !strings.Contains(string(encoded), "OutsideException: outside failure reaching broker.example.test:5672") {
		t.Errorf("the failure after the key region was lost: %s", encoded)
	}
	if h.provider.calls != 0 {
		t.Errorf("provider calls = %d", h.provider.calls)
	}
}

// Disabled log viewing does not produce log-derived availability evidence.
func TestEvidencePreviewReportsUnavailableLogs(t *testing.T) {
	h := newEvidenceHarness(t, "")
	h.srv.logsEnabled = false
	preview := h.preview(t)
	found := false
	for _, item := range preview.Items {
		if item.Summary == "Container log availability" && strings.Contains(item.Details, "source_unavailable=log_reads_disabled") {
			found = true
		}
	}
	if found || h.reads != 0 {
		t.Errorf("disabled logs leaked availability (reads=%d): %+v", h.reads, preview.Items)
	}
}

func TestResultKeepsThePreviewedCaptureTimeAfterALaterPreview(t *testing.T) {
	const first = "ERROR operation=load_catalog direction=outbound dependency=dep-6b2e41d0 status=404"
	const later = "ERROR operation=load_orders direction=outbound dependency=dep-9c07a3f5 status=503"
	t1 := time.Date(2026, 3, 4, 10, 1, 0, 0, time.UTC)
	clock := t1
	h := newEvidenceHarness(t, stampedLog(first))
	h.srv.snapshotsOnce.Do(func() {})
	h.srv.snapshots = newEvidenceSnapshotStore(func() time.Time { return clock })
	h.srv.aiRuntime.cache.now = func() time.Time { return clock }

	preview := h.preview(t) // T1
	clock = t1.Add(4 * time.Minute)
	if recorder := h.investigate(preview.SnapshotID); recorder.Code != http.StatusOK { // T2
		t.Fatalf("investigate: %d %s", recorder.Code, recorder.Body.String())
	}
	clock = t1.Add(9 * time.Minute)
	h.log = stampedLog(later)
	next := h.preview(t) // T3

	body := func(target string) string {
		recorder := h.get(target)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", target, recorder.Code)
		}
		return recorder.Body.String()
	}
	base := "/investigate?tab=ai&cluster=prod&issue=" + url.QueryEscape(h.selector)
	for name, page := range map[string]string{
		"reload with the used snapshot": body(base + "&snapshot=" + preview.SnapshotID),
		"after the later preview":       body(base + "&snapshot=" + next.SnapshotID),
	} {
		t.Run(name, func(t *testing.T) {
			if want := "Evidence captured " + formatWarRoomAITime(t1); !strings.Contains(page, want) {
				t.Errorf("capture time is not T1 (%q)", want)
			}
			if want := "Generated " + formatWarRoomAITime(t1.Add(4*time.Minute)); !strings.Contains(page, want) {
				t.Errorf("generated time is not T2 (%q)", want)
			}
			start := strings.Index(page, "Evidence used for this result")
			if start < 0 || strings.Count(page, "Evidence used for this result") != 1 || strings.Count(page, "load_catalog") != 1+strings.Count(page[:start], "load_catalog") {
				t.Fatalf("evidence is not listed once under Evidence used for this result")
			}
			used := page[start:]
			if end := strings.Index(used, "</aside>"); end > 0 {
				used = used[:end]
			}
			if !strings.Contains(used, ">[1]<") || !strings.Contains(used, "load_catalog") || strings.Contains(used, "load_orders") {
				t.Errorf("the evidence used is not the T1 snapshot: %s", used)
			}
			if strings.Contains(page[:start], "load_catalog") {
				t.Error("the used evidence is shown outside the collapsed list")
			}
			if strings.Contains(used, "<details class=\"ai-ev-row\" id=\"ai-ev-1\" open") {
				t.Error("evidence list is expanded")
			}
		})
	}
	if !strings.Contains(body(base+"&snapshot="+preview.SnapshotID), `id="ai-evidence-preview" hidden`) {
		t.Error("the used snapshot is offered again as a next preview")
	}
	if page := body(base + "&snapshot=" + next.SnapshotID); !strings.Contains(page, "Preview for next investigation") || !strings.Contains(page, "load_orders") {
		t.Error("the later preview is not labelled as a preview for the next investigation")
	}
}

// Evidence links to AI Analysis with snapshot A; the operator previews again
// (B) and investigates with B. A reload that still carries A must not offer A
// as the next request, and the result must be B's.
func TestSupersededPreviewIsNotOfferedAfterALaterResult(t *testing.T) {
	const first = "ERROR operation=load_catalog direction=outbound dependency=dep-6b2e41d0 status=404"
	const second = "ERROR operation=load_orders direction=outbound dependency=dep-9c07a3f5 status=503"
	t1 := time.Date(2026, 3, 4, 10, 1, 0, 0, time.UTC)
	clock := t1
	h := newEvidenceHarness(t, stampedLog(first))
	h.srv.snapshotsOnce.Do(func() {})
	h.srv.snapshots = newEvidenceSnapshotStore(func() time.Time { return clock })
	h.srv.aiRuntime.cache.now = func() time.Time { return clock }

	a := h.preview(t)
	clock = t1.Add(time.Minute)
	h.log = stampedLog(second)
	b := h.preview(t)
	clock = t1.Add(2 * time.Minute)
	if recorder := h.investigate(b.SnapshotID); recorder.Code != http.StatusOK {
		t.Fatalf("investigate with B: %d %s", recorder.Code, recorder.Body.String())
	}
	base := "/investigate?tab=ai&cluster=prod&issue=" + url.QueryEscape(h.selector)
	page := h.get(base + "&snapshot=" + a.SnapshotID).Body.String()
	if !strings.Contains(page, `id="ai-evidence-preview" hidden`) || strings.Contains(page, `data-snapshot="`+a.SnapshotID+`"`) {
		t.Fatal("superseded preview A is offered after the result generated from B")
	}
	used := page[strings.Index(page, "Evidence used for this result"):]
	if !strings.Contains(used, "load_orders") || strings.Contains(used, "load_catalog") {
		t.Fatal("the result is not B's evidence")
	}

	clock = t1.Add(3 * time.Minute)
	c := h.preview(t)
	if page := h.get(base + "&snapshot=" + c.SnapshotID).Body.String(); !strings.Contains(page, `data-snapshot="`+c.SnapshotID+`"`) {
		t.Fatal("a preview captured after the result is not offered as the next request")
	}
}

// A snapshot Investigate submitted may have reached the provider whatever the
// response, so the page never restores it as "Not sent": not on refresh, not
// when the same URL is reopened, not after a failed retry.
func TestAttemptedPreviewIsNeverRestoredAsUnsent(t *testing.T) {
	const unsent = `data-delivery="unsent">Not sent<`
	const unconfirmed = `data-delivery="unconfirmed">Delivery unconfirmed<`
	setup := func(t *testing.T) (*evidenceHarness, func(string) string, *time.Time) {
		clock := time.Date(2026, 3, 4, 10, 1, 0, 0, time.UTC)
		h := newEvidenceHarness(t, stampedLog("ERROR operation=load_catalog direction=outbound dependency=dep-6b2e41d0 status=404"))
		h.srv.snapshotsOnce.Do(func() {})
		h.srv.snapshots = newEvidenceSnapshotStore(func() time.Time { return clock })
		h.srv.aiRuntime.cache.now = func() time.Time { return clock }
		page := func(snapshot string) string {
			t.Helper()
			recorder := h.get("/investigate?tab=ai&cluster=prod&issue=" + url.QueryEscape(h.selector) + "&snapshot=" + snapshot)
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET: %d", recorder.Code)
			}
			return recorder.Body.String()
		}
		return h, page, &clock
	}

	t.Run("failed generation followed by refresh", func(t *testing.T) {
		h, page, _ := setup(t)
		h.provider.err = errors.New("synthetic provider outage")
		a := h.preview(t)
		if !strings.Contains(page(a.SnapshotID), unsent) {
			t.Fatal("a fresh preview is not shown as Not sent")
		}
		if recorder := h.investigate(a.SnapshotID); recorder.Code != http.StatusBadGateway || h.provider.callCount() != 1 {
			t.Fatalf("investigate: %d, provider calls %d", recorder.Code, h.provider.callCount())
		}
		reads, actions := h.reads, len(h.client.Actions())
		for _, view := range []string{"refresh", "reopened URL"} {
			body := page(a.SnapshotID)
			if strings.Contains(body, unsent) || !strings.Contains(body, unconfirmed) {
				t.Fatalf("%s: attempted snapshot restored as Not sent", view)
			}
			if !strings.Contains(body, `data-snapshot="`+a.SnapshotID+`"`) || !strings.Contains(body, "OpsCart cannot confirm whether the provider received it") {
				t.Fatalf("%s: the attempted preview is not offered for a deliberate retry with its delivery state", view)
			}
		}
		if h.provider.callCount() != 1 || h.reads != reads || len(h.client.Actions()) != actions {
			t.Fatal("rendering the page made a provider, log or Kubernetes request")
		}
		// A deliberate retry that fails again stays unconfirmed.
		if recorder := h.investigate(a.SnapshotID); recorder.Code != http.StatusBadGateway || h.provider.callCount() != 2 {
			t.Fatalf("retry: %d, provider calls %d", recorder.Code, h.provider.callCount())
		}
		if body := page(a.SnapshotID); strings.Contains(body, unsent) || !strings.Contains(body, unconfirmed) {
			t.Fatal("failed regeneration restored the snapshot as Not sent")
		}

		// Positive control: a fresh replacement preview has never been submitted.
		b := h.preview(t)
		if body := page(b.SnapshotID); !strings.Contains(body, unsent) || strings.Contains(body, unconfirmed) || !strings.Contains(body, `data-snapshot="`+b.SnapshotID+`"`) {
			t.Fatal("a fresh replacement preview is not shown as Not sent")
		}
	})

	t.Run("successful generation", func(t *testing.T) {
		h, page, _ := setup(t)
		a := h.preview(t)
		if recorder := h.investigate(a.SnapshotID); recorder.Code != http.StatusOK || h.provider.callCount() != 1 {
			t.Fatalf("investigate: %d, provider calls %d", recorder.Code, h.provider.callCount())
		}
		body := page(a.SnapshotID)
		if strings.Contains(body, `data-snapshot="`+a.SnapshotID+`"`) || !strings.Contains(body, `id="ai-evidence-preview" hidden`) || !strings.Contains(body, "Evidence used for this result") {
			t.Fatal("the used snapshot is offered again instead of being listed with its result")
		}
	})

	t.Run("expired preview", func(t *testing.T) {
		h, page, clock := setup(t)
		a := h.preview(t)
		*clock = clock.Add(evidenceSnapshotTTL + time.Minute)
		recorder := h.investigate(a.SnapshotID)
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "evidence_preview_expired") || h.provider.callCount() != 0 {
			t.Fatalf("expired investigate: %d %s, provider calls %d", recorder.Code, recorder.Body.String(), h.provider.callCount())
		}
		if body := page(a.SnapshotID); strings.Contains(body, `data-snapshot="`+a.SnapshotID+`"`) || !strings.Contains(body, `id="ai-evidence-preview" hidden`) {
			t.Fatal("an expired snapshot is offered")
		}
	})
}

func TestEvidencePreviewRejectsChangedTarget(t *testing.T) {
	for _, change := range []string{"reopened", "new incident", "replaced pod"} {
		t.Run(change, func(t *testing.T) {
			scan, db, pod := aiLogSignalsCrashFixture("prod", 1, true, false, 0)
			h := newEvidenceHarnessFor(t, scan, db, pod, stampedLog("ERROR connection refused"))
			preview := h.preview(t)
			reads := len(h.client.Actions())
			incident := &db.incidents["prod"][0]
			switch change {
			case "reopened":
				incident.ReopenCount++
			case "new incident":
				incident.FirstSeen = incident.FirstSeen.Add(time.Minute)
			case "replaced pod":
				key := pod.Namespace + "/" + pod.Name
				next := scan.aiPodEvidence.pods[key]
				next.uid = "different-pod"
				scan.aiPodEvidence.pods[key] = next
			}
			rec := h.investigate(preview.SnapshotID)
			if rec.Code != http.StatusConflict || h.provider.calls != 0 || len(h.client.Actions()) != reads {
				t.Fatalf("status %d, calls %d, extra reads %d", rec.Code, h.provider.calls,
					len(h.client.Actions())-reads)
			}
		})
	}
}

func TestEvidencePreviewBlocksStaleReads(t *testing.T) {
	h := newEvidenceHarness(t, stampedLog("ERROR connection refused"))
	setObservation(h.srv, "prod", time.Now().Add(-10*time.Minute))
	rec := h.post("/api/warroom/ai-evidence-preview", url.Values{"issue": {h.selector}})
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), aiReasonClusterNotReporting) {
		t.Fatalf("expected refusal for stale cluster, got %d", rec.Code)
	}
	if len(h.client.Actions()) != 0 || h.provider.calls != 0 || h.reads != 0 {
		t.Fatal("stale preview accessed external evidence")
	}
}
