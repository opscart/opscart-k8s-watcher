package main

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// The trace-lab reproduction end to end: one explicit read of the latest
// failed run leads with the Python failure, its own check, the Kubernetes
// impact and the recovery check, and names the analyzed execution by when
// it ended. No source text, credential or invented configuration cause
// reaches the panel, and nothing else is read.
func TestTraceLabDecision(t *testing.T) {
	h := newTraceLabHarness(t, traceWaiting, map[string]string{"opscart": "opscart"})
	w := h.analyze(store.IssueCrashLoop, "previous", traceLatestRun, "text/html")
	if w.Code != http.StatusOK || h.reads != 1 {
		t.Fatalf("analysis %d after %d reads: %s", w.Code, h.reads, w.Body.String())
	}
	body := w.Body.String()
	text := panelText(body)
	view := section(text, "", "View supporting evidence")
	for _, want := range []string{
		"Python TypeError at check.py:3 From logs",
		"The application used a None value where a value was required.",
		"Next check Inspect how the value used at check.py line 3 is populated, and handle a missing (None) value before that operation.",
		"Impact Exit code 1 · CrashLoopBackOff · 4,990 restarts",
		"Verify recovery Confirm a new run no longer reports TypeError at check.py line 3 and the container keeps running without new restarts.",
		"Not established: whether this failure caused the restarts.",
		"Previous run of container trace · exited ",
	} {
		if !strings.Contains(view, want) {
			t.Errorf("default view lacks %q:\n%s", want, view)
		}
	}
	for _, banned := range []string{traceCredential, "password", "required_value", "prefix +", "Secret", "ConfigMap",
		"environment variable", "Recommended action", "Read the"} {
		if strings.Contains(body, banned) {
			t.Errorf("panel shows %q", banned)
		}
	}
	// The interpreter's words appear once, as the quoted reason only.
	if n := strings.Count(body, "NoneType"); n != 1 || !strings.Contains(body,
		`<blockquote class="inv-intel-reported">can only concatenate str (not &#34;NoneType&#34;) to str</blockquote>`) {
		t.Errorf("the reported reason is not quoted exactly once (%d)", n)
	}
	// The default view leaves the supporting evidence closed.
	if !strings.Contains(body, `<details class="inv-intel-evidence" id="inv-intel-evidence">`) {
		t.Error("supporting evidence is not a closed disclosure")
	}

	// The JSON view carries the same decision.
	v := decodeView(t, h.analyze(store.IssueCrashLoop, "previous", traceLatestRun, ""))
	if d := v.Decision; d == nil || v.Primary == nil || d.Finding != v.Primary.ID || d.Action == nil || d.Verify == nil ||
		d.Verify.Code != "confirm_failure_recovered" || len(d.Impact) == 0 || d.ActionKind != "next_check" {
		t.Fatalf("decision %+v", v.Decision)
	}
	if !strings.HasPrefix(v.Logs.RunLabel, "Previous run · exited ") || !strings.HasSuffix(v.Logs.RunLabel, " with code 1") {
		t.Errorf("run label %q", v.Logs.RunLabel)
	}
}

// After the container restarts, "previous" names a newer run. A result
// keeps naming the execution it analyzed by when it ended, so it cannot be
// mistaken for the run the log viewer now calls previous; once Kubernetes
// no longer reports that execution, no label is invented.
func TestAnalyzedRunLabel(t *testing.T) {
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	// One clock for every state, so the same execution keeps its end time.
	now := time.Now().UTC().Truncate(time.Second)
	set := func(state traceLabState) {
		if err := h.client.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), traceLabPod(now, state), traceLabNS); err != nil {
			t.Fatal(err)
		}
	}
	set(traceTerminated)
	v := decodeView(t, h.analyze(store.IssueCrashLoop, "current", traceLatestRun, ""))
	ended := regexp.MustCompile(`^Current run · exited \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC with code 1$`)
	if !ended.MatchString(v.Logs.RunLabel) {
		t.Fatalf("run label %q", v.Logs.RunLabel)
	}
	when := strings.TrimSuffix(strings.TrimPrefix(v.Logs.RunLabel, "Current run · "), " with code 1")

	set(traceRunning)
	moved := decodeView(t, h.analyze(store.IssueCrashLoop, "previous", traceLatestRun, ""))
	if moved.Logs.RunLabel != "Previous run · "+when+" with code 1" {
		t.Fatalf("after the restart the same execution is %q, want it to end %q", moved.Logs.RunLabel, when)
	}
	panel := panelText(h.analyze(store.IssueCrashLoop, "previous", traceLatestRun, "text/html").Body.String())
	if !strings.Contains(panel, "Previous run of container trace · "+when+" with code 1") {
		t.Errorf("panel does not name the analyzed run by its end:\n%s", panel)
	}

	pod := traceLabPod(now, traceRestarted)
	target := investigation.Target{Container: "trace", Run: investigation.Run{ContainerID: traceLatestRun}}
	if label := executionLabel(pod, target); label != "" {
		t.Errorf("a run Kubernetes no longer reports is labeled %q", label)
	}
}

// An exception no rule has seen keeps its name, location, operation and
// code, gets a check built from them, and never a generic or invented cause.
func TestIntelligenceUnknownException(t *testing.T) {
	_, v := combine(t, unseenWorkerScenario(), true)
	p := newIntelligencePanel(v, store.IssueCrashLoop, investigationPageData{}, true)
	if p.Headline != "Node.js LedgerCursorRewoundError at cursor.js:141" || !p.FromLogs {
		t.Fatalf("headline %q", p.Headline)
	}
	if p.Action == nil || !strings.Contains(p.Action.Summary, "while resuming LedgerCursor at cursor.js line 141") ||
		!strings.Contains(p.Action.Summary, "ELEDGER_CURSOR_REWOUND") {
		t.Errorf("check %+v", p.Action)
	}
	if p.Verify != "Confirm LedgerCursor resumes successfully and the container keeps running without new restarts." {
		t.Errorf("verify %q", p.Verify)
	}
	text := panelText(renderPanel(t, p))
	for _, banned := range []string{"most common", "Memory limit", "ConfigMap", "Secret", "Rotate", "Recommended action", "@quasar"} {
		if strings.Contains(text, banned) {
			t.Errorf("panel shows %q", banned)
		}
	}
}

func TestCheckDoesNotRepeatHeadline(t *testing.T) {
	const check = "Check whether gate 4 is still held."
	for headline, want := range map[string]string{
		"Java GateHeld at Gate.java:39": check,
		"Java GateHeld at Gate.java:3":  check + " Reported as GateHeld at Gate.java line 39.",
		"Schema service is unavailable": check + " Reported as GateHeld at Gate.java line 39.",
	} {
		if got := withoutLocation(check+" Reported as GateHeld at Gate.java line 39.", headline); got != want {
			t.Errorf("%s: %q", headline, got)
		}
	}
	if got := withoutLocation(check, "Java GateHeld at Gate.java:39"); got != check {
		t.Error(got)
	}
}
