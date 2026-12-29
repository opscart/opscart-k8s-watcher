package main

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type replayCase struct {
	File, Ending string
	Expect       []string
	Negative     bool
	Lines        int
}

type replayResult struct {
	SelectedLines    []int
	ExcerptTruncated bool
	Withheld         []string
	Reported         *diagReported
	PanelSummary     string

	Excerpt                                             *string
	File, Mode, Window                                  string
	SourceLines, ServedLines, ServedBytes               int
	Logs                                                diagLogStatus
	Primary, Decision, Summary, Headline, Next, Verdict string
	FromLogs                                            bool
}

// TestDiagnosticReplay is opt-in. Only use synthetic fixtures. The report
// includes operator-visible text and must stay outside the repository.
func TestDiagnosticReplay(t *testing.T) {
	root := os.Getenv("OPSCART_REPLAY_DIR")
	if root == "" {
		t.Skip("set OPSCART_REPLAY_DIR to the unpacked synthetic harness")
	}
	out, err := os.OpenFile(os.Getenv("OPSCART_REPLAY_OUT"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	enc := json.NewEncoder(out)
	files, err := filepath.Glob(filepath.Join(root, "logs", "*.log"))
	if err != nil || len(files) != 29 {
		t.Fatalf("expected 29 short fixtures, got %d (%v)", len(files), err)
	}
	var cases []replayCase
	if err := json.Unmarshal(replayBytes(t, filepath.Join(root, "long", "manifest.json")), &cases); err != nil || len(cases) != 18 {
		t.Fatalf("invalid manifest (%v)", err)
	}
	for _, path := range files {
		cases = append(cases, replayCase{File: filepath.Base(path), Ending: "short"})
	}
	for _, c := range cases {
		dir := "long"
		modes := map[string][]string{
			"failed": {"backoff", "killed"}, "healthy": {"ready"}, "clean": {"clean"},
			"unready": {"unready"}, "short": {"backoff", "restarted", "killed", "unready"},
		}[c.Ending]
		if c.Ending == "short" {
			dir = "logs"
		}
		if len(modes) == 0 || filepath.Base(c.File) != c.File {
			t.Fatalf("invalid case %q", c.File)
		}
		lines := strings.Split(strings.TrimSuffix(string(replayBytes(t, filepath.Join(root, dir, c.File))), "\n"), "\n")
		if c.Lines != 0 && len(lines) != c.Lines {
			t.Fatalf("%s line count mismatch", c.File)
		}
		windows := []int{0}
		if dir == "long" || len(lines) > 200 {
			windows = append(windows, 500, 1000, 5000)
		}
		for _, mode := range modes {
			for _, window := range windows {
				t.Run(fmt.Sprintf("%s/%s/%d", c.File, mode, window), func(t *testing.T) {
					r := replayAnalysis(t, c, lines, mode, window)
					if err := enc.Encode(r); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
		if strings.HasPrefix(c.File, "L10_") {
			changed := strings.Replace(strings.Join(lines, "\n"), "GET /actuator/health 200", "Completed GET /actuator/health 200", 1)
			if changed == strings.Join(lines, "\n") {
				t.Fatal("missing probe for paired comparison")
			}
			for _, mode := range modes {
				r := replayAnalysis(t, c, strings.Split(changed, "\n"), mode, 5000)
				r.Window = "offline-5000-completed"
				if err := enc.Encode(r); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func replayBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Shift only kubelet timestamps, preserving spacing and application text.
func replayTimes(t *testing.T, lines []string, end time.Time) ([]string, time.Time) {
	t.Helper()
	times := make([]time.Time, len(lines))
	for i, s := range lines {
		stamp, _, _ := strings.Cut(s, " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			t.Fatalf("invalid kubelet timestamp on line %d", i+1)
		}
		times[i] = at
	}
	offset := end.Add(-time.Second).Sub(times[len(times)-1])
	shifted := make([]string, len(lines))
	for i, s := range lines {
		_, msg, _ := strings.Cut(s, " ")
		shifted[i] = times[i].Add(offset).UTC().Format("2006-01-02T15:04:05.000000000Z") + " " + msg
	}
	return shifted, times[0].Add(offset).Add(-time.Second)
}

func replayCluster(t *testing.T, lines []string, mode string) (*localHarness, *corev1.Pod, []string, string, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	profile := map[string]string{
		"backoff": "crash", "restarted": "crash", "killed": "startup-kill",
		"unready": "unready", "ready": "unready", "clean": "exit0",
	}[mode]
	pod, events, _ := evalPod(profile, now)
	s := &pod.Status.ContainerStatuses[0]
	end, run, id := now, "current", s.ContainerID
	if prev := s.LastTerminationState.Terminated; prev != nil {
		end, run, id = prev.FinishedAt.Time, "previous", prev.ContainerID
	}
	data, start := replayTimes(t, lines, end)
	if run == "previous" {
		s.LastTerminationState.Terminated.StartedAt = metav1.NewTime(start)
	} else {
		s.State.Running.StartedAt = metav1.NewTime(start)
		s.Ready = mode == "ready"
	}
	if mode == "restarted" {
		s.State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(end.Add(time.Second))}}
		s.ContainerID = "containerd://app-now"
	}
	if mode == "killed" {
		s.LastTerminationState.Terminated.ExitCode = 137
		pod.Spec.Containers[0].LivenessProbe = pod.Spec.Containers[0].StartupProbe
		pod.Spec.Containers[0].StartupProbe = nil
	}
	h := singleCluster(t, pod)
	if mode == "killed" {
		e := events[1]
		e.Message = "Container app failed liveness probe, will be restarted"
		e.LastTimestamp = metav1.NewTime(end.Add(-time.Second))
		if _, err := h.clients["lab"].CoreV1().Events(pod.Namespace).Create(context.Background(), &e, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return h, pod, data, run, id
}

func replayAnalysis(t *testing.T, c replayCase, lines []string, mode string, window int) replayResult {
	t.Helper()
	h, pod, data, run, id := replayCluster(t, lines, mode)
	r := replayResult{File: c.File, Mode: mode, Window: "dashboard", SourceLines: len(lines)}
	reads := 0
	h.srv.podLogReader = singleWindow(func(_ context.Context, _ kubernetes.Interface, ns, name string, o *corev1.PodLogOptions) ([]byte, error) {
		reads++
		if ns != pod.Namespace || name != pod.Name || o.Container != "app" || o.Previous != (run == "previous") || !o.Timestamps || o.TailLines == nil || o.LimitBytes == nil {
			t.Fatal("wrong log request")
		}
		n := int(*o.TailLines)
		if window > 0 {
			n = window
			r.Window = fmt.Sprintf("offline-%d", n)
		}
		tail := data[max(0, len(data)-n):]
		b := []byte(strings.Join(tail, "\n") + "\n")
		// Offline comparisons deliberately bypass both request limits.
		if window == 0 {
			b = b[:min(len(b), int(*o.LimitBytes))]
		}
		if reads == 3 && window == 0 {
			// Record only source positions and withholding categories, never raw lines.
			for _, block := range selectFailureBlocks(b, logFailures{}).Blocks {
				for _, pos := range block.Positions {
					r.SelectedLines = append(r.SelectedLines, len(data)-len(tail)+pos+1)
				}
			}
			excerpt := failureContextExcerpt(b, logFailures{})
			r.ExcerptTruncated, r.Withheld = excerpt.Truncated, excerpt.Withheld
		}
		if reads == 1 {
			r.ServedLines, r.ServedBytes = strings.Count(strings.TrimSuffix(string(b), "\n"), "\n")+1, len(b)
		} else if len(b) != r.ServedBytes {
			t.Fatal("evidence windows differ")
		}
		return b, nil
	})
	form := analysisForm(pod, "Pod/"+pod.Name, "app", run, id)
	v := decodeView(t, h.post("lab", form, nil))
	w := h.post("lab", form, func(req *http.Request) { req.Header.Set("Accept", "text/html") })
	if reads != 2 || !v.Logs.Analyzed || v.Logs.ContainerID != id || v.Logs.Run != run || w.Code != 200 {
		t.Fatalf("invalid replay: reads=%d outcome=%s status=%d", reads, v.Logs.Outcome, w.Code)
	}
	r.Logs = v.Logs
	r.Logs.RunLabel = ""
	r.Logs.Output = nil // exclude quoted last output from the report
	body := w.Body.String()
	r.Headline = replayPanelText(body, "inv-intel-headline")
	_, summary, _ := strings.Cut(body, `<p class="inv-intel-summary">`)
	brief, _, _ := strings.Cut(summary, "</p>")
	r.PanelSummary = html.UnescapeString(brief)
	r.Next = replayPanelText(body, "inv-intel-next-text")
	r.FromLogs = strings.Contains(body, "inv-intel-src\">From logs</span></h3>")
	if r.Headline == "" {
		t.Fatal("missing rendered headline")
	}
	if v.Primary != nil {
		r.Primary = v.Primary.Code
		r.Reported = v.Primary.Reported
	}
	if v.Decision != nil {
		findings := v.Others
		if v.Primary != nil {
			findings = append(findings, *v.Primary)
		}
		for _, f := range findings {
			if f.ID == v.Decision.Finding {
				r.Decision, r.Summary = f.Code, f.Summary
			}
		}
	}
	if window == 0 {
		r.Excerpt = replayExcerpt(t, h, pod, run)
		if reads != 3 {
			t.Fatal("expected exactly one separate AI evidence read")
		}
	}
	if c.Ending != "short" {
		r.Verdict = replayFocus(c, r)
	}
	return r
}

func replayPanelText(body, id string) string {
	_, rest, _ := strings.Cut(body, "id=\""+id+"\">")
	text, _, _ := strings.Cut(rest, "<")
	return strings.TrimSpace(html.UnescapeString(text))
}

// A token match is a screening signal only. Review the next check separately.
func replayFocus(c replayCase, r replayResult) string {
	app := r.Decision == string(investigation.FindingApplicationFailure)
	if c.Negative {
		if app {
			return "FALSE_ALARM"
		}
		return "QUIET"
	}
	if !app {
		return "MISS"
	}
	summary, _, _ := strings.Cut(r.Summary, " It also reported")
	summary, _, _ = strings.Cut(summary, " Earlier, it also reported")
	for _, word := range c.Expect {
		if strings.Contains(strings.ToLower(summary+" "+r.Next), strings.ToLower(word)) {
			return "HIT"
		}
	}
	return "WRONG_FOCUS"
}

// Collect the evidence that could enter a preview. Never submit a request.
func replayExcerpt(t *testing.T, h *localHarness, pod *corev1.Pod, run string) *string {
	t.Helper()
	h.srv.incidentEvidenceEnabled = true
	h.srv.logTransmission = aianalysis.LogTransmissionExcerpts
	var capture warRoomAICapture
	capture.Selection.Issue = warRoomIssue{Type: "crash_loop", Namespace: pod.Namespace, Resource: pod.Name}
	items, err := h.srv.collectInvestigationEvidenceFor(context.Background(), "lab", nil, capture, investigationFocus{Container: "app", Run: run})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.Type == aianalysis.EvidenceLogExcerpt {
			_, text, ok := strings.Cut(item.Details, "\n")
			if !ok {
				t.Fatal("missing excerpt body")
			}
			return &text
		}
		if strings.Contains(item.Details, "observed=no_shareable_diagnostic_excerpt") {
			return new(string)
		}
	}
	t.Fatal("missing excerpt status")
	return nil
}

// Exercise both paths in ordinary CI even without the external fixtures.
func TestDiagnosticReplaySameRun(t *testing.T) {
	lines := []string{
		"2026-01-01T00:00:01Z INFO batch started",
		"2026-01-01T00:00:02Z java.lang.OutOfMemoryError: Java heap space",
		"2026-01-01T00:00:03Z     at example.Batch.run(Batch.java:41)",
	}
	r := replayAnalysis(t, replayCase{Ending: "short"}, lines, "backoff", 0)
	if !r.FromLogs || r.Logs.Recognized == 0 || r.Next == "" || r.Excerpt == nil || !strings.Contains(*r.Excerpt, "OutOfMemoryError") {
		t.Fatalf("missing application evidence in replay: %+v", r)
	}
}
