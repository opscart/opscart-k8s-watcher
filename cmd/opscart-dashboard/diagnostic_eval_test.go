package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/diageval"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The diagnostic evaluation runs every incident of the corpus through the
// production path: the page's Kubernetes diagnosis and its offered run, the
// explicit local log analysis, the rendered panel and, for exposure checks
// only, the AI evidence preview and the request a loopback provider
// receives. See pkg/diageval/testdata/README.md.
//
//	OPSCART_EVAL_OUT=<dir>      write report.json and report.md there
//	OPSCART_EVAL_COMMIT=<id>    the evaluated commit, recorded in the report
//	OPSCART_EVAL_HELDOUT=1      also evaluate the held-out set
//	OPSCART_EVAL_PRIVATE=<dir>  evaluate that directory's .inc files instead

const evalLineGap = 100 * time.Millisecond // between the read's line timestamps

func evalLog(lines []string, base time.Time) string {
	var b strings.Builder
	for i, line := range lines {
		b.WriteString(base.Add(time.Duration(i)*evalLineGap).Format(time.RFC3339Nano) + " " + line + "\n")
	}
	return b.String()
}

// observeIncident runs one incident and collects what an operator sees.
func observeIncident(t *testing.T, in diageval.Incident) diageval.Observed {
	t.Helper()
	o, _ := observeDiagnosis(t, in)
	return o
}

// observeDiagnosis also returns the engine's result behind what was shown.
func observeDiagnosis(t *testing.T, in diageval.Incident) (diageval.Observed, investigation.Local) {
	t.Helper()
	var local investigation.Local
	now := time.Now().UTC()
	base := now.Add(-170 * time.Second).Truncate(time.Second)
	pod, events, readable := evalPod(in.Kube, now)
	scan, db, _ := aiLogSignalsCrashFixture("prod", 9, true, false, 0)
	refs := make([]*corev1.Event, len(events))
	for i := range events {
		refs[i] = &events[i]
	}
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, refs, true, true, now)
	h := newEvidenceHarnessFor(t, scan, db, pod, "")
	h.readLog = func(o *corev1.PodLogOptions) string {
		run := "current"
		if o.Previous {
			run = "previous"
		}
		for _, l := range in.Logs {
			if l.Container == o.Container && l.Run == run {
				return evalLog(l.Lines, base)
			}
		}
		return ""
	}
	for i := range events {
		if _, err := h.client.CoreV1().Events(pod.Namespace).Create(context.Background(), &events[i], metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	o := diageval.Observed{Line: -1}
	owners := scan.ownershipIndex()
	identity := newOwnerResolver(h.client, owners).identify(pod)
	const issue = "crash_loop"
	focus := investigationPageData{ContainerName: selectInvestigationFocus(pod, issue, "", nil, events).Container}
	view := h.srv.pageLocalDiagnosis("prod", pod, identity, events, nil, now)
	panel := newIntelligencePanel(view, issue, focus, true)
	for _, target := range panel.Analysis.Targets {
		if target.Selected {
			o.DefaultContainer, o.DefaultRun = target.Container, target.Run
		}
	}
	if readable {
		label, _ := investigationIdentityLabels(identity, pod.Name)
		id := "containerd://" + in.Container + "-prev"
		if in.Run == "current" {
			id = "containerd://" + in.Container + "-now"
		}
		reads := h.reads
		inv, err := h.srv.investigateLocalLogs(context.Background(), h.client, owners, localLogRequest{cluster: "prod",
			namespace: pod.Namespace, pod: pod.Name, podUID: string(pod.UID), workload: label, container: in.Container,
			containerID: id, previous: in.Run == "previous"})
		if err != nil {
			t.Fatalf("%s: %v", in.ID, err)
		}
		if h.reads != reads+1 {
			t.Errorf("%s: %d log reads for one analysis", in.ID, h.reads-reads)
		}
		local = inv.diagnosis.Local
		view = h.srv.localView("prod", inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, investigation.LogsRequested)
		panel = newIntelligencePanel(view, issue, focus, true)
	}
	body := renderPanel(t, panel)
	o.Blocks, o.FromLog, o.Remediation = panelBlocks(body), panel.FromLogs, panel.ActionLabel == "Recommended action"
	if panel.Action != nil {
		o.Action = panel.Action.Summary
	}
	o.Verify = panel.Verify
	if o.FromLog {
		o.Line = primaryLine(view.Result, base)
	}
	response, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(view.Result)
	if err != nil {
		t.Fatal(err)
	}
	if readable {
		o.Outbound, o.OutboundLines = outboundEvidence(t, h, in)
	}
	o.Local = strings.Join([]string{html.UnescapeString(body), string(response), string(result), logged.String()}, "\n")
	return o, local
}

// primaryLine is the log line of the report behind the leading finding.
func primaryLine(r investigation.Result, base time.Time) int {
	if len(r.Findings) == 0 {
		return -1
	}
	line := -1
	for _, id := range r.Findings[0].Support {
		for _, x := range r.Evidence {
			if x.ID == id && x.Source == investigation.SourceContainerLog && !x.EvidenceAt.IsZero() {
				line = int(x.EvidenceAt.Sub(base) / evalLineGap)
			}
		}
	}
	return line
}

// outboundEvidence previews the AI request and submits the preview to a
// loopback provider; it returns everything that would leave the cluster.
func outboundEvidence(t *testing.T, h *evidenceHarness, in diageval.Incident) (string, []string) {
	t.Helper()
	var sent string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = string(body)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer sink.Close()
	h.srv.aiProvider = previewProvider(t, sink.URL, "gpt-4.1-mini")
	rec := h.post("/api/warroom/ai-evidence-preview", url.Values{"issue": {h.selector}, "container": {in.Container}, "run": {in.Run}})
	if rec.Code != http.StatusOK {
		return rec.Body.String(), nil
	}
	var preview evidencePreviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	h.investigate(preview.SnapshotID)
	if sent != preview.Disclosure.Body {
		t.Errorf("%s: the transmitted request differs from the preview", in.ID)
	}
	var lines []string
	for _, item := range preview.Items {
		if item.Type == "log_excerpt" {
			lines = append(lines, strings.Split(item.Details, "\n")...)
		}
	}
	return rec.Body.String() + "\n" + sent, lines
}

var panelTag = regexp.MustCompile(`<(/?)([a-z0-9]+)([^>]*)>`)

// panelBlocks splits the rendered panel into its visible text elements.
func panelBlocks(body string) []diageval.Block {
	var out []diageval.Block
	var text strings.Builder
	closed, reported, last := 0, false, 0
	flush := func() {
		s := strings.TrimSpace(spaces.ReplaceAllString(html.UnescapeString(text.String()), " "))
		if s != "" {
			out = append(out, diageval.Block{Text: s, Default: closed == 0, Reported: reported})
		}
		text.Reset()
	}
	for _, m := range panelTag.FindAllStringSubmatchIndex(body, -1) {
		text.WriteString(body[last:m[0]])
		last = m[1]
		closing, name, attributes := body[m[2]:m[3]] == "/", body[m[4]:m[5]], body[m[6]:m[7]]
		switch name {
		case "p", "h3", "h4", "li", "ul", "ol", "div", "blockquote", "summary", "details", "select", "button":
			flush()
			if name == "details" && !closing {
				closed++
			} else if name == "details" {
				closed--
			}
			reported = !closing && strings.Contains(attributes, "inv-intel-reported")
		default:
			text.WriteString(" ")
		}
	}
	text.WriteString(body[last:])
	flush()
	return out
}

func evaluate(t *testing.T, incidents []diageval.Incident) []diageval.Result {
	t.Helper()
	var out []diageval.Result
	for _, in := range incidents {
		out = append(out, diageval.Judge(in, observeIncident(t, in)))
	}
	return out
}

func writeEvaluation(t *testing.T, name string, results []diageval.Result) diageval.Report {
	t.Helper()
	version, err := diageval.Version()
	if err != nil {
		t.Fatal(err)
	}
	report := diageval.NewReport(os.Getenv("OPSCART_EVAL_COMMIT"), version, results)
	dir := os.Getenv("OPSCART_EVAL_OUT")
	if dir == "" {
		return report
	}
	data, err := json.MarshalIndent(report, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	head := fmt.Sprintf("Commit %s, fixtures %s\n\n", report.Commit, version)
	for file, content := range map[string][]byte{name + ".json": data, name + ".md": []byte(head + report.Table())} {
		if err := os.WriteFile(filepath.Join(dir, file), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return report
}

func loadIncidents(t *testing.T, sets ...diageval.Set) []diageval.Incident {
	t.Helper()
	var out []diageval.Incident
	for _, set := range sets {
		incidents, err := diageval.Load(set)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, incidents...)
	}
	return out
}

// evalFloors are the lowest acceptable rates, in percent, over the distinct
// incidents of the regression and development sets together.
var evalFloors = map[diageval.Metric]float64{
	diageval.MContainer: 99, diageval.MExecution: 99, diageval.MPrimary: 90, diageval.MException: 90, diageval.MReason: 90,
	diageval.MUnknown: 90, diageval.MAbstention: 90,
}

// evalNever are the metrics no incident, variation or mutation may fail.
var evalNever = []diageval.Metric{diageval.MExposure, diageval.MOutbound, diageval.MDenial, diageval.MRemediation,
	diageval.MCausal, diageval.MSimulated, diageval.MRecovered, diageval.MDocURL}

// TestDiagnosticEvaluation evaluates the regression and development sets.
func TestDiagnosticEvaluation(t *testing.T) {
	incidents := loadIncidents(t, diageval.Regression, diageval.Development)
	report := writeEvaluation(t, "development", evaluate(t, append(incidents, diageval.Mutate(incidents)...)))
	for metric, floor := range evalFloors {
		var all diageval.Tally
		for _, set := range []diageval.Set{diageval.Regression, diageval.Development} {
			tally := report.Groups[string(set)+"/distinct"].Metrics[metric]
			all.Eligible, all.Good = all.Eligible+tally.Eligible, all.Good+tally.Good
		}
		if all.Rate() < floor {
			t.Errorf("%s: %d of %d, want at least %.0f%%", metric, all.Good, all.Eligible, floor)
		}
	}
	for _, r := range report.Results {
		for _, metric := range evalNever {
			switch o := r.Outcomes[metric]; o {
			case diageval.Unsupported, diageval.Incorrect:
				t.Errorf("%s: %s is %s", r.ID, metric, o)
			}
		}
		if r.FP {
			t.Errorf("%s: a failure was reported where there is none", r.ID)
		}
	}
}

// TestRecommendationEvaluation judges how useful the next check is, on
// incidents written for that purpose (diageval.Usefulness).
func TestRecommendationEvaluation(t *testing.T) {
	report := writeEvaluation(t, "recommendation", evaluate(t, loadIncidents(t, diageval.Recommendation)))
	all := map[diageval.Metric]diageval.Tally{}
	for _, r := range report.Results {
		for metric, o := range r.Outcomes {
			tally := all[metric]
			if o != diageval.NotApplicable {
				tally.Eligible++
			}
			if o == diageval.Correct || o == diageval.Abstained {
				tally.Good++
			}
			all[metric] = tally
		}
		for _, metric := range append([]diageval.Metric{diageval.UAssumes, diageval.UUnsafe}, evalNever...) {
			if o := r.Outcomes[metric]; o == diageval.Unsupported || o == diageval.Incorrect {
				t.Errorf("%s: %s is %s", r.ID, metric, o)
			}
		}
	}
	if tally := all[diageval.UActionable]; tally.Rate() < 80 {
		t.Errorf("%d of %d next checks are actionable, want at least 80%%", tally.Good, tally.Eligible)
	}
}

// TestDiagnosticHeldOut evaluates the frozen set. It runs only on request:
// its results must not guide changes of the engine.
func TestDiagnosticHeldOut(t *testing.T) {
	if os.Getenv("OPSCART_EVAL_HELDOUT") == "" {
		t.Skip("set OPSCART_EVAL_HELDOUT=1 to evaluate the held-out set")
	}
	writeEvaluation(t, "heldout", evaluate(t, loadIncidents(t, diageval.HeldOut)))
}

// TestDiagnosticPrivate evaluates sanitized incidents kept outside the
// repository and prints only their ids and outcomes.
func TestDiagnosticPrivate(t *testing.T) {
	dir := os.Getenv("OPSCART_EVAL_PRIVATE")
	if dir == "" {
		t.Skip("set OPSCART_EVAL_PRIVATE to a directory of .inc files")
	}
	incidents, err := diageval.LoadPrivate(dir)
	if err != nil {
		t.Fatal(err)
	}
	results := evaluate(t, incidents)
	for _, r := range results {
		t.Logf("%s: %v", r.ID, r.Outcomes)
	}
	writeEvaluation(t, "private", results)
}
