package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// newReadyHarness serves a finding for a container that is by now running and
// ready, without a restart, unless change says otherwise.
func newReadyHarness(t *testing.T, log string, change func(*corev1.Pod) []corev1.Event) *evidenceHarness {
	t.Helper()
	h, _, scanned := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
	h.readLog = func(*corev1.PodLogOptions) string { return stampedLog(log) }
	pod := scanned.DeepCopy()
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", true, 24*time.Hour, 0)}
	if change != nil {
		for _, e := range change(pod) {
			if _, err := h.client.CoreV1().Events(pod.Namespace).Create(context.Background(), &e, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := h.client.CoreV1().Pods(pod.Namespace).Update(context.Background(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	return h
}

func logEvidence(t *testing.T, r evidencePreviewResponse) string {
	t.Helper()
	for _, item := range r.Items {
		if item.Type == string(aianalysis.EvidenceLogExcerpt) || item.Summary == "Container log availability" {
			return item.Details
		}
	}
	t.Fatalf("no log evidence in %+v", r.Items)
	return ""
}

func unhealthyEvent(pod *corev1.Pod, at time.Time) corev1.Event {
	e := podEventFor(pod, "ev-ready", "Warning", "Unhealthy", "kubelet", "spec.containers{app}", "Readiness probe failed: HTTP probe failed with statuscode: 503", 4, 0)
	e.Name, e.FirstTimestamp, e.LastTimestamp = "ev-ready", metav1.NewTime(at), metav1.NewTime(at)
	return e
}

// An isolated error of a container that works is disclosed only when the
// operator asks for that log, or when Kubernetes shows a recent problem.
func TestIsolatedErrorsOfAReadyContainer(t *testing.T) {
	const isolated = "INFO serving\nERROR failed to load report: timeout\nINFO processed order"
	const text = "failed to load report: timeout"
	repeated := "INFO serving\n" + strings.Repeat("ERROR failed to connect to orders-queue:5672: connection refused\n", 4)
	restarted := func(ago time.Duration) func(*corev1.Pod) []corev1.Event {
		return func(pod *corev1.Pod) []corev1.Event {
			pod.Status.ContainerStatuses[0].LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 2, FinishedAt: metav1.NewTime(time.Now().Add(-ago))}
			return nil
		}
	}
	probed := func(ago time.Duration) func(*corev1.Pod) []corev1.Event {
		return func(pod *corev1.Pod) []corev1.Event { return []corev1.Event{unhealthyEvent(pod, time.Now().Add(-ago))} }
	}
	for _, tc := range []struct {
		name, log string
		change    func(*corev1.Pod) []corev1.Event
		fields    url.Values
		want      string
	}{
		{"isolated", isolated, nil, nil, "observed=only_isolated_failures_in_ready_container"},
		{"restarted long ago", isolated, restarted(48 * time.Hour), nil, "observed=only_isolated_failures_in_ready_container"},
		{"probe failed long ago", isolated, probed(48 * time.Hour), nil, "observed=only_isolated_failures_in_ready_container"},
		{"restarted recently", isolated, restarted(5 * time.Minute), nil, text},
		{"probe failed recently", isolated, probed(5 * time.Minute), nil, text},
		{"not ready", isolated, func(pod *corev1.Pod) []corev1.Event { pod.Status.ContainerStatuses[0].Ready = false; return nil }, nil, text},
		{"kept failing", repeated, nil, nil, "connection refused"},
		{"chosen container", isolated, nil, url.Values{"container": {"app"}, "run": {"current"}}, text},
		{"followed by a success", "ERROR failed to connect broker: timeout\nINFO broker reconnected after 2 attempts", func(pod *corev1.Pod) []corev1.Event { pod.Status.ContainerStatuses[0].Ready = false; return nil }, nil, "observed=failures_followed_by_success_or_handled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReadyHarness(t, tc.log, tc.change)
			fields := url.Values{"issue": {h.selector}}
			for k, v := range tc.fields {
				fields[k] = v
			}
			got := logEvidence(t, h.previewFor(t, fields))
			if !strings.Contains(got, tc.want) || strings.HasPrefix(tc.want, "observed=") && strings.Contains(got, "\n") {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if h.reads != 1 || h.provider.callCount() != 0 {
				t.Errorf("%d log reads and %d provider calls for a preview", h.reads, h.provider.callCount())
			}
		})
	}
}

// laboratory are the scenarios this repository's tests define, by what their
// containers log, with what a provider has to receive in either mode.
var laboratory = []struct{ name, log, strict, balanced string }{
	{"probe route 404", "INFO starting\nERROR Liveness probe failure: GET /this-path-does-not-exist returned HTTP 404\nexited with code 1", "GET /this-path-does-not-exist returned HTTP 404", "GET /this-path-does-not-exist returned HTTP 404"},
	{"redis refused", "INFO starting\nError: connect ECONNREFUSED 10.108.209.224:6379\n    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16)\nexited with code 1", "connect ECONNREFUSED [IP_", "connect ECONNREFUSED 10.108.x.x [IP-1]:6379"},
	{"S4 postgres login", "Starting orders worker\npsql: error: connection to server at \"orders-db\" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user \"devuser\"\nexited with code 2",
		"port 5432 failed: FATAL:  password authentication failed for user \"[USER_", "(10.111.x.x [IP-1]), port 5432 failed: FATAL:  password authentication failed for user \"dev*** [USER-1]\""},
	{"certificate missing", "Starting signer\nFailed to load signing certificate: /certs/tls.crt not found\nexited with code 1", "Failed to load signing certificate: /certs/tls.crt not found", "Failed to load signing certificate: /certs/tls.crt not found"},
}

// What a provider receives is what was previewed: the failure of the scenario
// and nothing that identifies it, whatever the mode.
func TestLaboratoryRequests(t *testing.T) {
	for _, tc := range laboratory {
		for _, mode := range []aianalysis.DisclosureMode{aianalysis.DisclosureStrict, aianalysis.DisclosureBalanced} {
			t.Run(tc.name+" "+map[bool]string{true: "balanced", false: "strict"}[mode == aianalysis.DisclosureBalanced], func(t *testing.T) {
				var sent []string
				sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					sent = append(sent, string(body))
					w.WriteHeader(http.StatusBadRequest)
				}))
				defer sink.Close()
				h, _, _ := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
				h.srv.disclosureMode = mode
				h.srv.aiProvider = previewProvider(t, sink.URL, "gpt-4.1-mini")
				h.readLog = func(*corev1.PodLogOptions) string { return stampedLog(tc.log) }
				preview := h.preview(t)
				if len(sent) != 0 {
					t.Fatal("a preview made a request")
				}
				want := tc.strict
				if mode == aianalysis.DisclosureBalanced {
					want = tc.balanced
				}
				details := logEvidence(t, preview)
				if !strings.Contains(details, want) || strings.Contains(details, "observed=") || h.options[0].Container != "app" || !h.options[0].Previous || h.reads != 1 {
					t.Errorf("%d reads, previewed\n%s\nwant %s", h.reads, details, want)
				}
				h.investigate(preview.SnapshotID)
				if len(sent) != 1 || sent[0] != preview.Disclosure.Body {
					t.Fatalf("%d requests; the request equals the preview: %v", len(sent), len(sent) == 1 && sent[0] == preview.Disclosure.Body)
				}
				quoted, _ := json.Marshal(details[strings.Index(details, "\n")+1:])
				if !strings.Contains(sent[0], strings.Trim(strings.ReplaceAll(string(quoted), `\\`, `\\\\`), `"`)[:20]) {
					t.Error("the request lacks the excerpt")
				}
				for _, private := range []string{"10.108.209.224", "10.111.43.219", "devuser", "Starting"} {
					if strings.Contains(sent[0], private) {
						t.Errorf("the request holds %q", private)
					}
				}
				t.Logf("\n%s", details)
			})
		}
	}
}
