package main

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	initFixtureLine = "ERROR operation=acquire_token dependency=dep-4f1a9c27 status=401" // the raw local view
	initSanitized   = "operation=acquire_token dependency=dep-4f1a9c27 status=401"       // what is sent
)

// A pod with two init containers: fetch completed after two restarts, setup is the
// one blocking startup after four, and app has never started. The distinct counts
// show which status entry each displayed value came from.
func initBlockedPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "init-identity-401-lab", Namespace: "opscart-ai-lab", CreationTimestamp: metav1.Now()},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "fetch"}, {Name: "setup"}},
			Containers:     []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "fetch", RestartCount: 2, State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed", ContainerID: "containerd://fetch-2"}},
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, ContainerID: "containerd://fetch-1"}}},
				{Name: "setup", RestartCount: 4,
					State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, ContainerID: "containerd://setup-4"}}},
			},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", RestartCount: 0,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}},
			}},
		},
	}
}

func newInitBlockedHarness(t *testing.T) *evidenceHarness {
	t.Helper()
	pod := initBlockedPod()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	scan := &clusterScan{
		report: &models.CloudCostReport{Timestamp: now, ClusterName: displayName("prod")},
		wasteAudit: &analyzer.WasteAudit{ScannedAt: now, StalePods: []analyzer.StalePod{{
			Name: pod.Name, Namespace: pod.Namespace, Kind: analyzer.StalePodZombie,
			Status: "PodStartupBlocked", Severity: "critical", RestartCount: 4, AgeDays: 1,
		}}},
	}
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, now)
	scan.PodWorkloads = map[string]models.WorkloadRef{pod.Namespace + "/" + pod.Name: {Kind: "Pod", Name: pod.Name, Namespace: pod.Namespace}}
	db := warRoomAITestStore{incidents: map[string][]store.IncidentSummary{"prod": {{
		Fingerprint: store.WorkloadFingerprintForPod(pod.Namespace, pod.Name, store.IssuePodStartupBlocked),
		Namespace:   pod.Namespace, Resource: pod.Name, IssueType: store.IssuePodStartupBlocked,
		Severity: "critical", Status: "active", FirstSeen: now.Add(-time.Hour), LastSeen: now,
	}}}}
	h := newEvidenceHarnessFor(t, scan, db, pod, "")
	h.readLog = func(opts *corev1.PodLogOptions) string {
		switch {
		case opts.Container == "setup" && opts.Previous:
			return stamped(initFixtureLine)
		case opts.Container == "fetch" && opts.Previous:
			return stamped("ERROR operation=download dependency=artifact-store status=503")
		default:
			return stamped("INFO nothing failed in this run")
		}
	}
	return h
}

var (
	optionPattern   = regexp.MustCompile(`<option value="([^"]*)" data-previous="(true|false)"[^>]*?( selected)?>([^<]*)</option>`)
	buttonPattern   = regexp.MustCompile(`<button class="inv-evidence-preview" id="inv-evidence-preview" type="button" data-endpoint="([^"]*)" data-selector="([^"]*)">Evidence to send</button>`)
	observationRows = regexp.MustCompile(`<span class="inv-scope-key">([^<]*)</span><span class="inv-scope-value[^"]*">([^<]*)</span>`)
)

func (h *evidenceHarness) evidencePage(t *testing.T) string {
	t.Helper()
	page := h.get("/investigate?cluster=prod&ns=opscart-ai-lab&pod=init-identity-401-lab&type=pod_startup_blocked")
	if page.Code != http.StatusOK {
		t.Fatalf("evidence page status %d", page.Code)
	}
	return page.Body.String()
}

func TestContainerLogsEvidenceToSendMatchesTheProviderRequest(t *testing.T) {
	h := newInitBlockedHarness(t)
	html := h.evidencePage(t)

	// Container Logs offers Evidence to send, and the old failure-block preview is gone.
	button := buttonPattern.FindStringSubmatch(html)
	if button == nil {
		t.Fatal("Container Logs has no Evidence to send control")
	}
	if strings.Contains(html, "Preview failure blocks") || strings.Contains(html, "failure-blocks/preview") {
		t.Fatal("the older failure-block preview is still offered")
	}
	if !strings.Contains(html, `id="inv-log-load"`) {
		t.Fatal("Load logs, the raw local view, was removed")
	}

	// The selection the operator sees: setup (init) is selected, with previous available.
	var selected string
	for _, option := range optionPattern.FindAllStringSubmatch(html, -1) {
		if option[3] != "" && option[1] != "current" && option[1] != "previous" {
			selected = option[1]
		}
		if option[1] == "setup" && option[2] != "true" {
			t.Fatal("previous should be available for setup")
		}
	}
	if selected != "setup" || !strings.Contains(html, `<option id="inv-log-previous" value="previous" selected>`) {
		t.Fatalf("rendered selection = %q, want setup with the previous run", selected)
	}

	// Submit what the page's script submits: the button's selector plus the selection.
	preview := h.previewFor(t, url.Values{"issue": {button[2]}, "container": {selected}, "run": {"previous"}})
	if preview.Container != "setup" || preview.Run != "previous" {
		t.Fatalf("preview selection = %s/%s", preview.Container, preview.Run)
	}
	var excerpt string
	for _, item := range preview.Items {
		if item.Type == string(aianalysis.EvidenceLogExcerpt) {
			excerpt = item.Details
		}
	}
	if !strings.Contains(excerpt, "container=setup; run=previous; observed_restart_count=4") || !strings.Contains(excerpt, initSanitized) {
		t.Fatalf("excerpt = %q", excerpt)
	}
	// The selection reached the log reader, and the single structured line survived.
	if len(h.options) != 1 || h.options[0].Container != "setup" || !h.options[0].Previous {
		t.Fatalf("log reads = %+v, want one read of setup with previous=true", h.options)
	}
	if !strings.Contains(excerpt, "operation=acquire_token") || !strings.Contains(excerpt, "status=401") {
		t.Fatalf("the 401 is missing from the preview: %q", excerpt)
	}

	// Load logs is untouched: it returns the raw line for the same selection.
	raw := h.get("/api/investigation/logs?cluster=prod&ns=opscart-ai-lab&pod=init-identity-401-lab&type=pod_startup_blocked&container=setup&previous=true")
	if raw.Code != http.StatusOK || !strings.Contains(raw.Body.String(), initFixtureLine) {
		t.Fatalf("load logs: %d %s", raw.Code, raw.Body.String())
	}
	if h.provider.calls != 0 {
		t.Fatalf("previewing made %d provider calls", h.provider.calls)
	}

	// Continuing to AI Analysis with the same snapshot id shows the same evidence...
	ai := h.get("/investigate?cluster=prod&tab=ai&issue=" + url.QueryEscape(button[2]) + "&snapshot=" + preview.SnapshotID)
	aiBody := ai.Body.String()
	if ai.Code != http.StatusOK || !strings.Contains(aiBody, `data-snapshot="`+preview.SnapshotID+`"`) || !strings.Contains(aiBody, initSanitized) {
		t.Fatalf("AI Analysis did not carry the snapshot: %d", ai.Code)
	}
	// ...and Investigate sends exactly it.
	if recorder := h.investigate(preview.SnapshotID); recorder.Code != http.StatusOK || h.provider.calls != 1 {
		t.Fatalf("investigate: %d calls=%d %s", recorder.Code, h.provider.calls, recorder.Body.String())
	}
	for _, item := range h.provider.requests[0].Evidence {
		if item.Type == aianalysis.EvidenceLogExcerpt && item.Details != excerpt {
			t.Fatalf("the provider received a different excerpt:\nprovider: %q\npreview:  %q", item.Details, excerpt)
		}
	}
	if got, want := strings.Join(evidenceDetails(h.provider.requests[0].Evidence), "\n"), strings.Join(previewDetails(preview.Items), "\n"); got != want {
		t.Fatalf("the provider received different evidence than Container Logs previewed:\nprovider: %s\npreview:  %s", got, want)
	}
	if h.reads != 2 { // one for the preview, one for Load logs
		t.Errorf("pod log reads = %d", h.reads)
	}

	// A snapshot is not valid for another issue, so AI Analysis shows nothing carried over.
	other := h.get("/investigate?cluster=prod&tab=ai&issue=" + url.QueryEscape(button[2]) + "&snapshot=0123456789abcdef0123456789abcdef")
	if strings.Contains(other.Body.String(), "data-snapshot=") {
		t.Error("an unknown snapshot id was carried into AI Analysis")
	}
}

func TestEvidenceToSendHonorsTheSelectedContainerAndRun(t *testing.T) {
	h := newInitBlockedHarness(t)
	selector := buttonPattern.FindStringSubmatch(h.evidencePage(t))[2]
	excerptOf := func(response evidencePreviewResponse) string {
		for _, item := range response.Items {
			if item.Type == string(aianalysis.EvidenceLogExcerpt) || item.Summary == "Container log availability" {
				return item.Details
			}
		}
		return ""
	}

	fetch := h.previewFor(t, url.Values{"issue": {selector}, "container": {"fetch"}, "run": {"previous"}})
	if got := excerptOf(fetch); !strings.Contains(got, "container=fetch; run=previous; observed_restart_count=2") || !strings.Contains(got, "dependency=artifact-store") {
		t.Errorf("fetch/previous evidence = %q", got)
	}
	setup := h.previewFor(t, url.Values{"issue": {selector}, "container": {"setup"}, "run": {"previous"}})
	if got := excerptOf(setup); !strings.Contains(got, "container=setup; run=previous") || strings.Contains(got, "artifact-store") {
		t.Errorf("setup/previous evidence = %q", got)
	}
	if fetch.SnapshotID == setup.SnapshotID {
		t.Error("different selections shared one snapshot")
	}
	// A restarted-and-waiting container has no running current run; it is reported as such.
	current := h.previewFor(t, url.Values{"issue": {selector}, "container": {"setup"}, "run": {"current"}})
	if got := excerptOf(current); !strings.Contains(got, "run=current") || !strings.Contains(got, "source_unavailable=current_run_not_running") {
		t.Errorf("setup/current evidence = %q", got)
	}

	// Validation is unchanged: unknown or malformed containers, and a previous run that
	// never existed, are refused rather than replaced by another container or run.
	for _, tc := range []struct {
		name   string
		fields url.Values
		status int
	}{
		{"unknown container", url.Values{"issue": {selector}, "container": {"ghost"}, "run": {"previous"}}, http.StatusNotFound},
		{"malformed container", url.Values{"issue": {selector}, "container": {"Not_A_Label"}}, http.StatusBadRequest},
		{"unknown run", url.Values{"issue": {selector}, "container": {"setup"}, "run": {"older"}}, http.StatusBadRequest},
		{"app never started", url.Values{"issue": {selector}, "container": {"app"}, "run": {"previous"}}, http.StatusConflict},
	} {
		if recorder := h.post("/api/warroom/ai-evidence-preview", tc.fields); recorder.Code != tc.status {
			t.Errorf("%s: status %d: %s", tc.name, recorder.Code, recorder.Body.String())
		}
	}
	for _, options := range h.options {
		if options.Container == "app" {
			t.Error("a refused selection still read the app container's log")
		}
	}
	if h.provider.calls != 0 {
		t.Errorf("provider calls = %d", h.provider.calls)
	}
}

func TestCurrentObservationUsesTheSelectedInitContainersOwnStatus(t *testing.T) {
	h := newInitBlockedHarness(t)
	rows := map[string]string{}
	for _, row := range observationRows.FindAllStringSubmatch(h.evidencePage(t), -1) {
		rows[strings.TrimSpace(row[1])] = strings.TrimSpace(row[2])
	}
	// setup's own entry: four restarts and CrashLoopBackOff. Neither fetch's two
	// restarts nor app's PodInitializing placeholder may leak into the card.
	if rows["Container"] != "setup" || rows["Container type"] != "Init container" || rows["Restarts"] != "4" ||
		rows["Container state"] != "Waiting" || rows["Waiting reason"] != "CrashLoopBackOff" {
		t.Errorf("Current observation = container %q, restarts %q, state %q (%q)", rows["Container"], rows["Restarts"], rows["Container state"], rows["Waiting reason"])
	}

	// A running init container reports Running and its own restart count.
	running := initBlockedPod()
	running.Status.InitContainerStatuses[1] = corev1.ContainerStatus{Name: "setup", RestartCount: 1, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}
	if _, err := h.client.CoreV1().Pods(running.Namespace).Update(context.Background(), running, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	rows = map[string]string{}
	for _, row := range observationRows.FindAllStringSubmatch(h.evidencePage(t), -1) {
		rows[strings.TrimSpace(row[1])] = strings.TrimSpace(row[2])
	}
	if rows["Container"] != "setup" || rows["Restarts"] != "1" || rows["Container state"] != "Running" {
		t.Errorf("running init container: container %q, restarts %q, state %q", rows["Container"], rows["Restarts"], rows["Container state"])
	}
}

func TestSelectionChangesDiscardThePreviewInThePage(t *testing.T) {
	// The invalidation is page script, so check the contract it implements: the
	// preview and the AI Analysis link are cleared on either selection change,
	// and the selection is submitted only once the operator changed it.
	html := newInitBlockedHarness(t).evidencePage(t)
	if !strings.Contains(html, `<script defer src="/static/investigation_logs.js"></script>`) {
		t.Fatal("the Evidence page does not load the log viewer script")
	}
	script, err := staticFS.ReadFile("static/investigation_logs.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"container.addEventListener('change', function () { containerChosen = true; clearEvidence(); })",
		"source.addEventListener('change', function () { runChosen = true; clearEvidence(); })",
		"aiTab.setAttribute('href',aiTabBase)",
		"'snapshot='+encodeURIComponent(payload.snapshot_id)",
		"var form = { issue: previewBtn.dataset.selector };",
		"if (chosen) form.container = container.value;",
		"if (chosen || runChosen) form.run = source.value;",
		"body:new URLSearchParams(form)",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("page script lacks %q", want)
		}
	}
	if !strings.Contains(html, `id="inv-tab-ai"`) {
		t.Error("the AI Analysis tab cannot be re-linked")
	}
}
