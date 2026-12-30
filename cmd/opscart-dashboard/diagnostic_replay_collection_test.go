package main

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// collectionResult is a replayResult whose local analysis collected the log
// itself. Its AI excerpt still comes from that path's own single read.
type collectionResult struct {
	replayResult
	Notes      []string
	Unranked   []string // failures kept from before a gap
	AIRequests int
}

// TestDiagnosticReplayCollection replays the 143 dashboard scenarios of
// TestDiagnosticReplay with the collector's own requests against each whole
// fixture. It is opt-in, and its report stays outside the repository.
func TestDiagnosticReplayCollection(t *testing.T) {
	root := os.Getenv("OPSCART_REPLAY_DIR")
	if root == "" {
		t.Skip("set OPSCART_REPLAY_DIR to the unpacked synthetic harness")
	}
	out, err := os.OpenFile(os.Getenv("OPSCART_REPLAY_COLLECTION_OUT"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	enc := json.NewEncoder(out)
	var cases []replayCase
	if err := json.Unmarshal(replayBytes(t, filepath.Join(root, "long", "manifest.json")), &cases); err != nil || len(cases) != 18 {
		t.Fatalf("invalid manifest (%v)", err)
	}
	files, err := filepath.Glob(filepath.Join(root, "logs", "*.log"))
	if err != nil || len(files) != 29 {
		t.Fatalf("expected 29 short fixtures, got %d (%v)", len(files), err)
	}
	for _, path := range files {
		cases = append(cases, replayCase{File: filepath.Base(path), Ending: "short"})
	}
	modes := map[string][]string{"failed": {"backoff", "killed"}, "healthy": {"ready"}, "clean": {"clean"},
		"unready": {"unready"}, "short": {"backoff", "restarted", "killed", "unready"}}
	rows := 0
	for _, c := range cases {
		dir := "long"
		if c.Ending == "short" {
			dir = "logs"
		}
		lines := strings.Split(strings.TrimSuffix(string(replayBytes(t, filepath.Join(root, dir, filepath.Base(c.File)))), "\n"), "\n")
		for _, mode := range modes[c.Ending] {
			rows++
			t.Run(fmt.Sprintf("%s/%s", c.File, mode), func(t *testing.T) {
				if err := enc.Encode(replayCollection(t, c, lines, mode)); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	if rows != 143 {
		t.Fatalf("%d rows, want 143", rows)
	}
}

func replayCollection(t *testing.T, c replayCase, lines []string, mode string) collectionResult {
	t.Helper()
	h, pod, data, run, id := replayCluster(t, lines, mode)
	r := collectionResult{replayResult: replayResult{File: c.File, Mode: mode, Window: "dashboard", SourceLines: len(lines)}}
	log := []byte(strings.Join(data, "\n") + "\n")
	reads := 0
	h.srv.podLogReader = logServer(func() []byte { return log }, func(o *corev1.PodLogOptions) {
		reads++
		if o.Container != "app" || o.Previous != (run == "previous") || !o.Timestamps || o.LimitBytes == nil {
			t.Fatal("wrong log request")
		}
	})
	form := analysisForm(pod, "Pod/"+pod.Name, "app", run, id)
	v := decodeView(t, h.post("lab", form, nil))
	first := reads
	w := h.post("lab", form, func(req *http.Request) { req.Header.Set("Accept", "text/html") })
	cov := v.Logs.Coverage
	if reads != 2*first || cov == nil || cov.Requests != first || first > maxLogRequests || !v.Logs.Analyzed ||
		v.Logs.ContainerID != id || v.Logs.Run != run || w.Code != 200 {
		t.Fatalf("invalid replay: reads=%d coverage=%+v outcome=%s status=%d", reads, cov, v.Logs.Outcome, w.Code)
	}
	r.Logs, r.Notes, r.ServedLines, r.ServedBytes = v.Logs, cov.notes(), v.Logs.Lines, int(cov.Bytes)
	r.Logs.RunLabel, r.Logs.Output = "", nil
	r.Logs.Coverage.FirstAt, r.Logs.Coverage.LastAt = nil, nil // relative to the test's clock
	body := w.Body.String()
	r.Headline = replayPanelText(body, "inv-intel-headline")
	_, summary, _ := strings.Cut(body, `<p class="inv-intel-summary">`)
	brief, _, _ := strings.Cut(summary, "</p>")
	r.PanelSummary, r.Next = html.UnescapeString(brief), replayPanelText(body, "inv-intel-next-text")
	r.FromLogs = strings.Contains(body, "inv-intel-src\">From logs</span></h3>")
	if v.Primary != nil {
		r.Primary, r.Reported = v.Primary.Code, v.Primary.Reported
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
	r.Excerpt = replayExcerpt(t, h, pod, run)
	if r.AIRequests = reads - 2*first; r.AIRequests != first {
		t.Fatalf("the AI evidence path made %d reads", r.AIRequests)
	}
	if c.Ending != "short" {
		r.Verdict = replayFocus(c, r.replayResult)
	}
	return r
}

// The required DI-06D case, without external fixtures: a failure at line
// 500 of 50,000 and its recovery in the part that is not read.
func TestDiagnosticReplayUnseenRecovery(t *testing.T) {
	lines := make([]string, 50000)
	for i := range lines {
		lines[i] = fmt.Sprintf("2026-01-01T%02d:%02d:%02dZ INFO batch item %d stored in the ledger partition for the daily settlement run", i/3600, i/60%60, i%60, i)
	}
	set := func(line int, text string) { lines[line-1] = lines[line-1][:21] + text }
	set(500, "ERROR Failed to connect to broker kafka-0:9092: connection refused")
	set(15000, "INFO Reconnected to broker kafka-0:9092 successfully")
	r := replayCollection(t, replayCase{Ending: "short"}, lines, "unready")
	if r.Decision != string(investigation.FindingApplicationFailure) || r.Logs.Coverage.Complete || !r.Logs.Coverage.EarlierLeads ||
		strings.Contains(r.Headline+r.PanelSummary, "recover") || !strings.Contains(strings.Join(r.Notes, " "), "not shown to have lasted") {
		t.Fatalf("%s %q %+v notes %q", r.Decision, r.PanelSummary, r.Logs.Coverage, r.Notes)
	}
}
