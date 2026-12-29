package main

import (
	"bytes"
	"context"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// renderPanel renders the panel body as the page and the endpoint do.
func renderPanel(t *testing.T, p intelligencePanel) string {
	t.Helper()
	var buf bytes.Buffer
	if err := getInvestigationTmpl().ExecuteTemplate(&buf, "inv-intel-body", p); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

var (
	markup = regexp.MustCompile(`<[^>]+>`)
	spaces = regexp.MustCompile(`\s+`)
)

// panelText is the panel's visible text, one space between words.
func panelText(body string) string {
	return strings.TrimSpace(spaces.ReplaceAllString(html.UnescapeString(markup.ReplaceAllString(body, " ")), " "))
}

// section is the panel's text between two headings, or to its end.
func section(text, from, to string) string {
	i := strings.Index(text, from)
	if i < 0 {
		return ""
	}
	rest := text[i+len(from):]
	if j := strings.Index(rest, to); to != "" && j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// TestIntelligenceAcceptanceWorkloads checks what an operator reads for the
// seven acceptance workloads, before and after the explicit log analysis.
func TestIntelligenceAcceptanceWorkloads(t *testing.T) {
	type state struct {
		headline, outcome, coverage, action string
		reason                              string // the reported reason, quoted once
		want, forbid                        []string
	}
	cases := map[string]struct{ before, after state }{
		"java-identity": {
			before: state{headline: "Running but failing readiness (HTTP 503)", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally",
				want: []string{"Readiness HTTP 503", "The cause is not verified", "Impact Running but not ready"}},
			after: state{headline: "Token acquisition rejected (HTTP 401)", outcome: "Partial diagnosis",
				coverage: "Kubernetes + current run logs", action: "Analyze again",
				want: []string{"Current run of container app · running since", "2 lines examined, 1 signal recognized · 1 log finding",
					"Token acquisition rejected (HTTP 401) From logs", "simulated by a fault drill, not an observed expiry",
					"Not established: whether this failure caused the readiness failure.",
					"Next check Check the identity provider's diagnostic", "whether the simulated expiry is still being injected",
					"Impact Readiness probe HTTP 503",
					"Verify recovery Confirm the acquire_token request to mock-identity succeeds and the container becomes Ready.",
					"Possible relationship Both failures were observed in the current run of container app. Whether one caused the other is not verified.",
					"Running but failing readiness (HTTP 503)", "Check whether the readiness endpoint /ready", "acquire_token HTTP 401"},
				forbid: []string{"Recommended action", "Failures in the same run", "the evidence does not establish that one caused the other",
					"credential expired.", "Rotate"}},
		},
		"java-downstream-404": {
			before: state{headline: "Running but failing readiness (HTTP 503)", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally"},
			after: state{headline: "Outbound GET /v1/catalog returned HTTP 404", outcome: "Partial diagnosis",
				coverage: "Kubernetes + current run logs", action: "Analyze again",
				want: []string{"Outbound GET /v1/catalog returned HTTP 404 From logs", "mock-catalog",
					"Next check Compare the observed dependency route GET /v1/catalog", "with the deployed mock-catalog API",
					"Impact Readiness probe HTTP 503", "Confirm the GET /v1/catalog request to mock-catalog succeeds", "Possible relationship"},
				forbid: []string{"Recommended action", "/v2", "Token"}},
		},
		"init-identity-401-lab": {
			before: state{headline: "Init container setup exits with code 1", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally",
				want: []string{"Application containers wait for an init container", "Container setup (init)", "Run Previous run"}},
			after: state{headline: "Token acquisition rejected (HTTP 401)", outcome: "Partial diagnosis",
				coverage: "Kubernetes + init container logs", action: "Analyze again",
				want: []string{"Previous run of init container setup · exited", "the rejection reason is unknown",
					"Impact Exit code 1 · Application containers not started · CrashLoopBackOff · 31 restarts",
					"the init container exits 0 so the application containers can start",
					"previous run of init container setup. Whether one caused the other is not verified.",
					"Token acquisition from mock-identity succeeds, init container setup exits 0, and the app starts.",
					"Init container setup exits with code 1", "Part of the log was not examined"},
				forbid: []string{"Recommended action", "Container app exits", "simulated"}},
		},
		"init-identity-lab": {
			before: state{headline: "Init container setup exits with code 1", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally"},
			after: state{headline: "Token acquisition rejected (HTTP 401)", outcome: "Partial diagnosis",
				coverage: "Kubernetes + init container logs", action: "Analyze again",
				want: []string{"Current run of init container setup", "simulated client secret expiry",
					"do not rotate the credential on the strength of a simulated expiry"},
				forbid: []string{"Recommended action"}},
		},
		"trace-lab-1796224596": {
			before: state{headline: "Container trace exits with code 1", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally",
				want: []string{"Exit code 1", "Impact CrashLoopBackOff · 4,712 restarts", "--previous"}},
			after: state{headline: "Python TypeError at main.py:8", outcome: "Partial diagnosis",
				coverage: "Kubernetes + previous run logs", action: "Analyze again",
				want: []string{"6 lines examined, 1 signal recognized · 1 log finding", "Python TypeError at main.py:8 From logs",
					"The application used a None value where a value was required.",
					"Next check Inspect how the value used at main.py line 8 is populated",
					"Impact Exit code 1 · CrashLoopBackOff · 4,712 restarts",
					"Verify recovery Confirm a new run no longer reports TypeError at main.py line 8 and the container keeps running without new restarts.",
					"Not established: whether this failure caused the restarts.",
					"Container trace exits with code 1", "Possible relationship", "Previous container log"},
				reason: `unsupported operand type(s) for +: 'NoneType' and 'int'`,
				forbid: []string{"NoneType", "Recommended action", "Logs were examined, but", "Secret", "ConfigMap", "environment variable"}},
		},
		"missing-pvc-lab": {
			before: state{headline: "Referenced PersistentVolumeClaim not found (scheduler report)", outcome: "Supported finding", coverage: "Kubernetes evidence only",
				want: []string{"FailedScheduling", "PersistentVolumeClaim opscart-lab-absent-data",
					"Next check Ask an operator with existing read access to verify whether claim opscart-lab-absent-data exists",
					"No application logs are available because this container has not started.", "OpsCart did not read the related configuration",
					"kubectl describe pvc 'opscart-lab-absent-data' -n 'opscart-ai-lab' --context 'opscart'"},
				forbid: []string{"Analyze", "kubectl logs", "Recommended action", "volume_claim", "From logs"}},
		},
		"checkout-api": {
			before: state{headline: "Probable: liveness probe HTTP 404 at /this-path-does-not-exist causes the restarts", outcome: "Partial diagnosis",
				coverage: "Kubernetes evidence only", action: "Analyze logs locally",
				want:   []string{"Probable, not confirmed: no Killing event is retained for the latest run", "Container nginx exits with code 0", "Liveness HTTP 404"},
				forbid: []string{"Outbound", "outbound", "Recommended action", "historical", "Confirmed"}},
			after: state{headline: "Probable: liveness probe HTTP 404 at /this-path-does-not-exist causes the restarts", outcome: "Partial diagnosis",
				coverage: "Kubernetes + previous run logs", action: "Analyze again",
				want:   []string{"4 lines examined, 1 signal recognized · 1 log finding", "Logged /this-path-does-not-exist HTTP 404"},
				forbid: []string{"Outbound", "outbound", "dependency route", "is healthy.", "From logs"}},
		},
	}
	internal := regexp.MustCompile(`\b(F\d|log1\.\d|status\.\d|event\.\d|spec\.\d|cause_not_verified|diagnosis_partial|readiness_probe_failing)\b`)
	seen := 0
	for _, s := range combinedScenarios() {
		tc, ok := cases[s.name]
		if !ok {
			t.Fatalf("no expectations for %s", s.name)
		}
		seen++
		t.Run(s.name, func(t *testing.T) {
			check := func(withLogs bool, want state) {
				_, v := combine(t, s, withLogs)
				body := renderPanel(t, newIntelligencePanel(v, "crash_loop", investigationPageData{}, true))
				text := panelText(body)
				if p := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true); p.Headline != want.headline ||
					p.OutcomeLabel != want.outcome || p.Coverage != want.coverage || p.Analysis.Action != want.action {
					t.Errorf("logs=%v: headline %q outcome %q coverage %q action %q", withLogs, p.Headline, p.OutcomeLabel, p.Coverage, p.Analysis.Action)
				}
				for _, w := range want.want {
					if !strings.Contains(text, w) {
						t.Errorf("logs=%v: missing %q in\n%s", withLogs, w, text)
					}
				}
				if want.reason != "" && strings.Count(text, want.reason) != 1 {
					t.Errorf("logs=%v: the reported reason is not quoted once in\n%s", withLogs, text)
				}
				text = strings.ReplaceAll(text, want.reason, "") // the application's words, not OpsCart's
				for _, f := range append(want.forbid, s.noText...) {
					if strings.Contains(text, f) {
						t.Errorf("logs=%v: shows %q", withLogs, f)
					}
				}
				if m := internal.FindString(text); m != "" {
					t.Errorf("logs=%v: internal identifier %q shown to the operator", withLogs, m)
				}
				// The default view names the primary finding once; the
				// supporting evidence does not list it as an additional finding.
				if n := strings.Count(section(text, "", "View supporting evidence"), want.headline); n != 1 ||
					strings.Contains(section(text, "Additional findings", "Possible relationship"), want.headline) {
					t.Errorf("logs=%v: headline count %d", withLogs, n)
				}
			}
			check(false, tc.before)
			if s.read != nil {
				check(true, tc.after)
			}
		})
	}
	if seen != len(cases) {
		t.Fatalf("checked %d of %d workloads", seen, len(cases))
	}
}

// A validated remediation from the engine is the recommended action, with
// its preconditions; without one there is no recommended action.
func TestIntelligenceRemediation(t *testing.T) {
	pod := fixturePod("apps", "api-1", "uid-api-1", nil, corev1.Container{Name: "api", Image: "registry.example.com/api:1"})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "api", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
		Reason: "CreateContainerConfigError", Message: `configmap "app-settings" not found`}}}}
	subject := standalone("lab", pod)
	ev := evidence(pod)
	d, err := diagnoseCombined(context.Background(), subject, ev, investigation.LogsNotRequested, nil, kubeNow)
	if err != nil || !d.Local.Matched {
		t.Fatalf("no diagnosis: %v", err)
	}
	srv := &server{logsEnabled: true, podLogReader: localReader, kubectlContexts: map[string]string{"lab": "lab"}}
	v := srv.localView("lab", pod, fixtureIdentity(subject), ev, d, investigation.LogsNotRequested)
	if len(v.Remedy) == 0 {
		t.Fatal("the engine supplied no remediation for a missing ConfigMap")
	}
	text := panelText(renderPanel(t, newIntelligencePanel(v, "crash_loop", investigationPageData{}, true)))
	fix := section(text, "Recommended action", "Verify recovery")
	if !strings.Contains(fix, "Create or restore ConfigMap app-settings in namespace apps from its approved source") {
		t.Fatalf("remediation not shown as the recommended action:\n%s", text)
	}
	if !strings.Contains(text, "Configuration reference missing") || !strings.Contains(section(text, "Other checks", ""), "Verify that ConfigMap app-settings exists") {
		t.Fatalf("finding or next check missing:\n%s", text)
	}

	without := *v
	without.Remedy, without.Decision = nil, nil
	if text := panelText(renderPanel(t, newIntelligencePanel(&without, "crash_loop", investigationPageData{}, true))); strings.Contains(text, "Recommended action") {
		t.Fatal("a recommended action without an engine remediation")
	}
}

// Without a matching rule the panel draws no conclusion, shows what
// Kubernetes reports and points at the evidence; unavailable evidence says
// so. Neither falls back to generic causes.
func TestIntelligenceFallback(t *testing.T) {
	undiagnosed := &localDiagnosisView{Available: true, Namespace: "apps", Pod: diagPod{Name: "api-1", UID: "uid-1"},
		Collect: diagCollection{Status: "complete", Events: true}, Logs: diagLogStatus{Access: "not_requested", Permitted: true},
		Targets: []diagLogTarget{{Container: "api", Run: "current", ContainerID: "containerd://api-1"}}}
	focus := investigationPageData{Observation: &containerObservation{Container: "api", StatusReported: false}}
	p := newIntelligencePanel(undiagnosed, "crash_loop", focus, true)
	text := panelText(renderPanel(t, p))
	for _, want := range []string{"No local diagnosis", "No local rule explains this state", "Kubernetes reports Container status is not reported",
		"OpsCart draws no conclusion from this evidence", "Review the current observation and recent events", "Analyze logs locally"} {
		if !strings.Contains(text, want) {
			t.Errorf("fallback missing %q in\n%s", want, text)
		}
	}
	for _, generic := range []string{"most common cause", "Memory limit", "Verify ConfigMaps", "Recommended fix", "Verify recovery"} {
		if strings.Contains(text, generic) {
			t.Errorf("fallback shows %q", generic)
		}
	}

	rejected := *undiagnosed
	rejected.Available, rejected.Limits = false, []diagLimit{{Code: string(investigation.GapUnsupported)}}
	text = panelText(renderPanel(t, newIntelligencePanel(&rejected, "crash_loop", investigationPageData{}, true)))
	if !strings.Contains(text, "Analysis unavailable") || !strings.Contains(text, "Limited available evidence") ||
		!strings.Contains(text, "Some collected evidence is not interpreted") {
		t.Errorf("unavailable diagnosis:\n%s", text)
	}
	if p := newIntelligencePanel(nil, "crash_loop", investigationPageData{}, true); p.State != "unavailable" || p.Analysis.Action != "" {
		t.Errorf("nil diagnosis panel %+v", p)
	}
}

// The default view is one decision; every other finding, check and
// recovery criterion stays in the supporting evidence, each listed once.
func TestIntelligenceFindingsAndVerification(t *testing.T) {
	for _, s := range combinedScenarios() {
		if s.name != "init-identity-401-lab" {
			continue
		}
		_, v := combine(t, s, true)
		v.Verify = append(v.Verify, v.Verify[0])
		p := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true)
		if p.Action == nil || p.Verify == "" || len(p.Impact) == 0 {
			t.Fatalf("decision %+v %q %v", p.Action, p.Verify, p.Impact)
		}
		if len(p.Supporting) != len(v.Result.Findings)-2 { // less the primary and the relation's statement
			t.Fatalf("supporting %d of %d findings", len(p.Supporting), len(v.Result.Findings))
		}
		if slices.Contains(p.OtherVerify, p.Verify) || len(p.OtherVerify) != len(slices.Compact(slices.Clone(p.OtherVerify))) {
			t.Fatalf("verification %q %+v", p.Verify, p.OtherVerify)
		}
		if slices.ContainsFunc(p.OtherChecks, func(a intelAction) bool { return a.Summary == p.Action.Summary }) {
			t.Fatal("the chosen action is repeated among the other checks")
		}
		body := renderPanel(t, p)
		if !strings.Contains(body, `<details class="inv-intel-evidence" id="inv-intel-evidence">`) {
			t.Fatal("supporting evidence is not behind a disclosure")
		}
		titles := map[string]int{}
		for _, f := range append([]intelFinding{{Title: p.Headline}}, p.Supporting...) {
			titles[f.Title]++
		}
		for title, n := range titles {
			if n != 1 {
				t.Errorf("finding %q listed %d times", title, n)
			}
		}
		return
	}
	t.Fatal("scenario missing")
}

// Requested reads that yield nothing to interpret are never presented as
// analyzed or as healthy, and the Kubernetes diagnosis stays.
func TestIntelligenceLogNotices(t *testing.T) {
	base := func(outcome string, analyzed bool, recognized int) *localDiagnosisView {
		return &localDiagnosisView{Available: true, Matched: true, Outcome: string(investigation.OutcomePartial),
			Collect: diagCollection{Status: "complete"}, Logs: diagLogStatus{Access: "requested", Permitted: true, Analyzed: analyzed,
				Outcome: outcome, Container: "app", Run: "previous", Lines: 3, Recognized: recognized},
			Result: investigation.Result{Findings: []investigation.Finding{{ID: "F1", Code: investigation.FindingExitNonZero,
				Summary: "Container app's previous run ended with Error, exit code 1."}}},
			Limits: []diagLimit{{Code: string(investigation.GapLogDenied)}, {Code: string(investigation.GapCauseUnverified)}}}
	}
	for _, tc := range []struct {
		outcome  string
		analyzed bool
		want     string
		coverage string
	}{
		{"denied", false, "access was denied", "Kubernetes evidence only"},
		{"timeout", false, "timed out", "Kubernetes evidence only"},
		{"unavailable", false, "retains no log", "Kubernetes evidence only"},
		{"unattributed", false, "restarted during analysis", "Kubernetes evidence only"},
		{"failed", false, "read failed", "Kubernetes evidence only"},
		{"empty", true, "produced no log output", "Kubernetes + previous run logs"},
		{"lines", true, "not evidence of a healthy application", "Kubernetes + previous run logs"},
	} {
		p := newIntelligencePanel(base(tc.outcome, tc.analyzed, 0), "crash_loop", investigationPageData{}, true)
		text := panelText(renderPanel(t, p))
		if !strings.Contains(p.LogNotice, tc.want) || p.Coverage != tc.coverage || p.Headline == "" {
			t.Errorf("%s: notice %q coverage %q", tc.outcome, p.LogNotice, p.Coverage)
		}
		if strings.Contains(text, "Access to the container log was denied") {
			t.Errorf("%s: the log limitation repeats the notice", tc.outcome)
		}
		if !tc.analyzed && strings.Contains(text, "lines examined") {
			t.Errorf("%s: a failed read is shown as examined", tc.outcome)
		}
	}
	// Recognized signals that support no finding are not a finding either.
	p := newIntelligencePanel(base("lines", true, 2), "crash_loop", investigationPageData{}, true)
	if p.LogNotice != "OpsCart recognized 2 signals in the log, but none supports a finding it can interpret. That is not evidence of a healthy application." ||
		p.Analyzed != "Previous run of container app" || p.LogStats != "3 lines examined, 2 signals recognized · no log finding" {
		t.Errorf("recognized signals without a finding: %q %q %q", p.LogNotice, p.Analyzed, p.LogStats)
	}
}

// Evidence, application labels and engine text render as text: a hostile
// value never becomes markup, and an unknown code gets a neutral title.
func TestIntelligenceHostileText(t *testing.T) {
	const hostile = `<img src=x onerror=alert(1)><script>window.__x=1</script>`
	v := &localDiagnosisView{Available: true, Matched: true, Outcome: "diagnosis_partial", Namespace: "apps",
		Pod:     diagPod{Name: "api-1", UID: `uid"><u>x`},
		Collect: diagCollection{Status: "complete"}, Logs: diagLogStatus{Access: "requested", Permitted: true, Analyzed: true,
			Outcome: "lines", Container: "app", Run: "current", Lines: 2, Recognized: 1},
		Targets: []diagLogTarget{{Container: "app", Run: "current", ContainerID: `containerd://"><script>`}},
		Result: investigation.Result{
			Evidence: []investigation.Observation{{ID: "log1.1", Code: investigation.CodeRequestFailed, Source: investigation.SourceContainerLog,
				Status: 401, Target: investigation.Target{Container: "app", Recency: investigation.RecencyCurrent},
				Detail: investigation.Detail{Operation: hostile, Method: "GET", Path: "/" + hostile}}},
			Findings: []investigation.Finding{
				{ID: "F1", Code: "made_up_code", Summary: hostile},
				{ID: "F2", Code: investigation.FindingRouteRejected, Summary: hostile, Support: []string{"log1.1"},
					Strength: investigation.StrengthReported, Target: investigation.Target{Container: "app"}}}},
		Next:   []diagAction{{Summary: hostile, Command: "kubectl logs '" + hostile + "'"}},
		Verify: []diagAction{{Summary: hostile}}}
	body := renderPanel(t, newIntelligencePanel(v, "crash_loop", investigationPageData{}, true))
	for _, raw := range []string{"<script", "<img", `"><u>`, `"><script>`} {
		if i := strings.Index(body, raw); i >= 0 {
			t.Fatalf("hostile value rendered as markup %q: …%s…", raw, body[max(0, i-80):min(len(body), i+40)])
		}
	}
	text := panelText(body)
	if !strings.Contains(text, "Diagnostic finding") || !strings.Contains(text, "Outbound GET /"+hostile+" returned HTTP 401") {
		t.Fatalf("titles:\n%s", text)
	}
}

// The panel names the run the operator analyzed, not a guess: the analyzed
// run is preselected, else a run of the primary finding's container.
func TestIntelligenceAnalysisSelection(t *testing.T) {
	targets := []diagLogTarget{{Container: "setup", Init: true, Run: "previous", ContainerID: "c://s-1"},
		{Container: "app", Run: "previous", ContainerID: "c://a-1"}, {Container: "app", Run: "current", ContainerID: "c://a-2"}}
	v := &localDiagnosisView{Available: true, Matched: true, Namespace: "apps", Pod: diagPod{Name: "p", UID: "u"},
		Workload: diagWorkload{Label: "Deployment/api"}, Logs: diagLogStatus{Access: "not_requested", Permitted: true},
		Primary: &diagFinding{Container: "app"}, Targets: targets,
		Result: investigation.Result{Findings: []investigation.Finding{{ID: "F1", Code: investigation.FindingExitNonZero}}}}
	a := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true).Analysis
	if a.Action != "Analyze logs locally" || !a.Targets[1].Selected || a.Targets[0].ContainerLabel != "setup (init)" || a.Targets[0].Label != "Previous run" ||
		a.Work != "Deployment/api" || a.PodUID != "u" || a.Type != "crash_loop" {
		t.Fatalf("analysis %+v", a)
	}
	v.Logs = diagLogStatus{Access: "requested", Permitted: true, Analyzed: true, Outcome: "lines", Container: "app", Run: "current"}
	if a := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true).Analysis; a.Action != "Analyze again" || !a.Targets[2].Selected {
		t.Fatalf("analyzed run not selected: %+v", a)
	}
	// The run a failed probe ended shows why it failed; the run that replaced
	// it cannot yet. The operator's analyzed run still comes first.
	v.Result.Findings = []investigation.Finding{{ID: "F1", Code: investigation.FindingProbeRestart, Target: investigation.Target{Container: "app"}}}
	v.Primary = &diagFinding{Container: "app", Run: "current"}
	if a := newIntelligencePanel(v, "", investigationPageData{}, true).Analysis; !a.Targets[2].Selected {
		t.Fatalf("the analyzed run lost its selection: %+v", a)
	}
	v.Logs = diagLogStatus{Access: "not_requested", Permitted: true}
	if a := newIntelligencePanel(v, "", investigationPageData{}, true).Analysis; !a.Targets[1].Selected {
		t.Fatalf("the run the probe ended is not selected: %+v", a)
	}
	v.Result.Findings[0].Code = investigation.FindingExitNonZero
	if a := newIntelligencePanel(v, "", investigationPageData{}, true).Analysis; !a.Targets[2].Selected {
		t.Fatalf("the previous run became a general default: %+v", a)
	}
	v.Logs.Permitted = false
	if a := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true).Analysis; a.Targets != nil ||
		a.Unavailable != "Application log analysis is disabled in this deployment." {
		t.Fatalf("disabled analysis offered: %+v", a)
	}
	body := renderPanel(t, newIntelligencePanel(&localDiagnosisView{Available: true, Logs: diagLogStatus{Permitted: true}}, "", investigationPageData{}, true))
	if strings.Contains(body, `id="inv-intel-run"`) {
		t.Fatal("an analysis action without a readable run")
	}
}

// The Evidence page asks the local analysis endpoint for the panel body. It
// is the same selection, one log read, no log content; JSON stays the
// default and failures keep the endpoint's JSON error contract.
func TestIntelligencePanelEndpoint(t *testing.T) {
	pod := backoffPod("trace-1", "uid-trace-1")
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	asPage := func(r *http.Request) { r.Header.Set("Accept", "text/html") }

	h := singleCluster(t, pod)
	h.data = tokenLog()
	w := h.post("lab", form, asPage)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || h.readCount() != 1 {
		t.Fatalf("status %d type %q reads %d", w.Code, w.Header().Get("Content-Type"), h.readCount())
	}
	text := panelText(body)
	for _, want := range []string{`id="inv-intel-body"`, `data-pod-uid="uid-trace-1"`, `data-analyzed="true"`} {
		if !strings.Contains(body, want) {
			t.Errorf("panel missing %s", want)
		}
	}
	for _, want := range []string{"Kubernetes + previous run logs", "Token acquisition rejected (HTTP 401)", "Container trace exits with code 1", "Analyze again"} {
		if !strings.Contains(text, want) {
			t.Errorf("panel text missing %q:\n%s", want, text)
		}
	}
	for _, leaked := range []string{logSentinel, "client_secret", "starting", "<html", "<script"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("panel carries %q", leaked)
		}
	}
	if h.srv.aiProvider != nil {
		t.Fatal("the harness has an AI provider")
	}

	if v := decodeView(t, h.post("lab", form, nil)); !v.Logs.Analyzed || h.readCount() != 2 {
		t.Fatalf("JSON view %+v after %d reads", v.Logs, h.readCount())
	}

	stale := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-10")
	w = h.post("lab", stale, asPage)
	if w.Code != http.StatusConflict || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || h.readCount() != 2 {
		t.Fatalf("stale run: status %d type %q reads %d", w.Code, w.Header().Get("Content-Type"), h.readCount())
	}

	h.srv.logsEnabled = false
	if w := h.post("lab", form, asPage); w.Code != http.StatusNotFound || h.readCount() != 2 {
		t.Fatalf("disabled analysis: status %d reads %d", w.Code, h.readCount())
	}
}

// The analyzed run is named once in view: the coverage label names it when
// the pod has one container, else the note does. When it ended, and its full
// name for screen readers, are always stated.
func TestIntelligenceAnalyzedRunNamedOnce(t *testing.T) {
	target := func(container string, init bool) diagLogTarget {
		return diagLogTarget{Container: container, Run: "previous", Init: init, label: "Previous run · exited 2026-12-29 15:00:59 UTC with code 2"}
	}
	for _, tc := range []struct {
		name       string
		targets    []diagLogTarget
		notStarted []string
		named      bool
	}{
		{"one container", []diagLogTarget{target("app", false)}, nil, true},
		{"a sidecar", []diagLogTarget{target("app", false), target("proxy", false)}, nil, false},
		{"another container not started", []diagLogTarget{target("app", false)}, []string{"worker"}, false},
		{"an init container", []diagLogTarget{target("app", true)}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &localDiagnosisView{Targets: tc.targets, notStarted: tc.notStarted}
			v.Logs.Analyzed, v.Logs.Permitted, v.Logs.Container, v.Logs.Run, v.Logs.RunLabel = true, true, "app", "previous", tc.targets[0].label
			p := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true)
			if p.RunNamed != tc.named || !strings.HasPrefix(p.Analyzed, "Previous run of ") || p.AnalyzedWhen != "exited 2026-12-29 15:00:59 UTC with code 2" {
				t.Fatalf("named %v, run %q, when %q", p.RunNamed, p.Analyzed, p.AnalyzedWhen)
			}
			var buf bytes.Buffer
			if err := getInvestigationTmpl().ExecuteTemplate(&buf, "inv-intel-body", p); err != nil {
				t.Fatal(err)
			}
			body := buf.String()
			if strings.Contains(body, `<span class="inv-sr">Previous run of `) != tc.named || !strings.Contains(body, " · "+p.AnalyzedWhen+"</span>") {
				t.Errorf("run note does not match named=%v", tc.named)
			}
			// The toolbar names the run and keeps the rest as its tooltip.
			if !strings.Contains(body, `<option title="`+tc.targets[0].label+`"`) || !strings.Contains(body, ">Previous run</option>") {
				t.Error("toolbar run choice")
			}
		})
	}
}
