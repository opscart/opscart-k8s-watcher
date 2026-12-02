package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const initFixtureLine = "ERROR operation=acquire_token dependency=mock-identity status=401"

// A pod whose setup init container has restarted while app has never started.
func initBlockedPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "init-identity-401-lab", Namespace: "opscart-ai-lab", CreationTimestamp: metav1.Now()},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "setup"}},
			Containers:     []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name: "setup", RestartCount: 1,
				State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1}},
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", RestartCount: 0,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}},
			}},
		},
	}
}

func newInitBlockedHarness(t *testing.T) *previewHarness {
	t.Helper()
	pod := initBlockedPod()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	scan := &clusterScan{
		report: &models.CloudCostReport{Timestamp: now, ClusterName: displayName("prod")},
		wasteAudit: &analyzer.WasteAudit{ScannedAt: now, StalePods: []analyzer.StalePod{{
			Name: pod.Name, Namespace: pod.Namespace, Kind: analyzer.StalePodZombie,
			Status: "PodStartupBlocked", Severity: "critical", RestartCount: 1, AgeDays: 1,
		}}},
	}
	h := &previewHarness{provider: &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}}
	h.srv, _, _ = newAILogSignalsTestServer("prod", scan, warRoomAITestStore{}, h.provider, pod)
	h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, opts *corev1.PodLogOptions) ([]byte, error) {
		if opts.Container != "setup" || !opts.Previous {
			t.Fatalf("unexpected log read: container=%q previous=%v", opts.Container, opts.Previous)
		}
		return []byte("2026-11-30T11:59:00.123456789Z " + initFixtureLine + "\n"), nil
	}
	return h
}

func (h *previewHarness) request(target string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.SetBasicAuth("operator", "test-password")
	recorder := httptest.NewRecorder()
	h.srv.newMux().ServeHTTP(recorder, request)
	return recorder
}

func TestEvidenceContainerLogsForInitContainerThatBlocksStartup(t *testing.T) {
	h := newInitBlockedHarness(t)
	page := h.request("/investigate?cluster=prod&ns=opscart-ai-lab&pod=init-identity-401-lab&type=pod_startup_blocked")
	if page.Code != http.StatusOK {
		t.Fatalf("evidence page status %d", page.Code)
	}
	html := page.Body.String()

	// Rendered selection: setup is selectable, selected, and previous is available for it.
	if !regexp.MustCompile(`<option value="setup" data-previous="true" selected>setup \(init\) · 1 restarts</option>`).MatchString(html) {
		t.Fatalf("setup is not the selected, previous-capable option: %s", regexp.MustCompile(`<option[^>]*>[^<]*</option>`).FindAllString(html, -1))
	}
	if !regexp.MustCompile(`<option value="app" data-previous="false">app · 0 restarts</option>`).MatchString(html) {
		t.Fatal("app should be listed with previous unavailable")
	}
	if !strings.Contains(html, `<option id="inv-log-previous" value="previous" selected>`) {
		t.Fatal("previous should be the default source for the restarted init container")
	}

	// Parameters the buttons send come from the rendered panel and selection.
	panel := regexp.MustCompile(`id="container-logs" data-cluster="([^"]*)" data-namespace="([^"]*)" data-pod="([^"]*)" data-issue-type="([^"]*)"`).FindStringSubmatch(html)
	if panel == nil {
		t.Fatal("container log panel not rendered")
	}
	query := func(container string, previous bool) string {
		values := url.Values{"cluster": {panel[1]}, "ns": {panel[2]}, "pod": {panel[3]}, "type": {panel[4]}, "container": {container}}
		values.Set("previous", map[bool]string{true: "true", false: "false"}[previous])
		return values.Encode()
	}

	logs := h.request("/api/investigation/logs?" + query("setup", true))
	var logBody struct {
		Logs      string `json:"logs"`
		Container string `json:"container"`
		Source    string `json:"source"`
	}
	if logs.Code != http.StatusOK || json.Unmarshal(logs.Body.Bytes(), &logBody) != nil ||
		!strings.Contains(logBody.Logs, initFixtureLine) || logBody.Container != "setup" || logBody.Source != "previous" {
		t.Fatalf("load logs: status %d body %s", logs.Code, logs.Body.String())
	}

	preview := h.request("/api/investigation/failure-blocks/preview?" + query("setup", true))
	response := decodePreview(t, preview)
	if response.Status != "selected" || len(response.Blocks) != 1 ||
		strings.Join(response.Blocks[0].Entries, "|") != "operation=acquire_token dependency=mock-identity status=401" {
		t.Fatalf("preview = %+v", response)
	}
	if h.provider.calls != 0 {
		t.Errorf("preview or log load made %d AI provider calls", h.provider.calls)
	}

	// The never-started app has no previous logs, and unknown names stay rejected.
	for _, tc := range []struct {
		name, query string
		status      int
		message     string
	}{
		{"app previous", query("app", true), http.StatusConflict, "previous logs are unavailable"},
		{"unknown container", query("ghost", false), http.StatusNotFound, "container not found"},
		{"malformed container", query("Not_A_Label", false), http.StatusBadRequest, "invalid log request"},
	} {
		for _, endpoint := range []string{"/api/investigation/logs?", "/api/investigation/failure-blocks/preview?"} {
			recorder := h.request(endpoint + tc.query)
			if recorder.Code != tc.status || !strings.Contains(recorder.Body.String(), tc.message) {
				t.Errorf("%s %s: status %d body %s", tc.name, endpoint, recorder.Code, recorder.Body.String())
			}
		}
	}
	if recorder := h.request("/api/investigation/logs?" + strings.Replace(query("setup", true), "pod_startup_blocked", "bogus_type", 1)); recorder.Code != http.StatusBadRequest {
		t.Errorf("unknown issue type status %d", recorder.Code)
	}
}
