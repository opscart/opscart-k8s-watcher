package main

import (
	"bytes"
	"cmp"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// OpsCart Intelligence is the Evidence page's presentation of one unified
// local investigation (localDiagnosisView). The page renders it from the
// Kubernetes-only diagnosis; the local analysis endpoint renders the same
// template from the combined diagnosis, so the first and the updated panel
// never diverge. It interprets nothing: findings, their order, their
// relations, actions and limits are the engine's. It only chooses compact
// titles and labels for engine codes and structured values, and never reads
// the engine's sentences to decide anything.

// intelligencePanel is one rendering of the panel body. The default view
// is the engine's decision: the primary finding (Headline, Summary,
// Caveat), the one action that addresses it, its Kubernetes impact and the
// recovery check. Everything else the engine concluded is kept for the
// supporting evidence the operator can expand.
type intelligencePanel struct {
	State        string // diagnosed, undiagnosed or unavailable
	Outcome      string // the engine outcome or outcomeConfirmed, for styling
	OutcomeLabel string
	Coverage     string
	Analyzed     string         // the analyzed run and its container
	AnalyzedWhen string         // when that run ran or ended, as the log viewer states it
	RunNamed     bool           // Coverage alone already identifies the analyzed run
	LogStats     string         // what the analysis examined and recognized
	LogNotice    string         // a requested read that yielded nothing to interpret
	LogNoticeBad bool           // the read failed rather than yielded nothing
	LogCoverage  []string       // what the analysis read of the run's available log
	LogPartial   bool           // LogCoverage states a limitation, so it is shown first
	Competing    []intelFinding // failures of which none is shown to lead
	Selection    []string       // how the leading failure was chosen among the reported ones
	Headline     string
	Summary      string         // one or two sentences about the primary finding
	Detail       string         // the engine's full statement, when Summary condenses it
	Caveat       string         // what the evidence leaves open that the summary must not hide
	Reported     *intelReported // the application's own explanation, or why none is shown
	Output       *intelReported // the run's last output, when no failure was recognized in it
	FromLogs     bool
	Observed     string   // undiagnosed: what Kubernetes reports for the focus container
	Facts        []string // and the observation's own statements
	Action       *intelAction
	ActionLabel  string // Recommended action for an established remediation, else Next check
	Impact       []string
	ImpactOf     string // the container Impact describes
	Verify       string
	AIHref       string // the AI Analysis tab, when it can generate a second opinion
	Supporting   []intelFinding
	Relations    []intelRelation
	OtherReports []intelFinding // other failures the log reports, with their reasons
	OtherChecks  []intelAction
	OtherVerify  []string
	Limits       []string
	Refs         []intelRef
	Analysis     intelAnalysis
}

type intelFinding struct {
	Title    string
	Summary  string
	Tag      string // how the evidence stands, when not simply observed
	FromLogs bool
	Reported *intelReported
}

type intelRelation struct {
	Kind  string // the engine's relationship
	Label string
	Text  string
	About string // the two findings it relates
}

type intelAction struct {
	Summary     string
	Command     string
	CommandNote string
}

// intelRef links an evidence label to the page section that shows it. A
// log reference also names the run so the viewer can select it.
type intelRef struct {
	Label, Href, Container, Run string
}

// intelAnalysis is the explicit local log analysis offer: the request
// fields the endpoint binds to and the runs the backend listed as readable.
type intelAnalysis struct {
	Permitted                          bool
	Unavailable                        string // why nothing can be analyzed
	Again                              bool
	Type, Namespace, Pod, PodUID, Work string
	Action                             string
	NotStarted                         string // the investigated container has no log, though others may
	Targets                            []intelTarget
}

type intelTarget struct {
	Label, Container, Run, ContainerID string // Label names the run
	Detail                             string // Label with when the run ran or ended
	ContainerLabel                     string
	Selected                           bool
	Preferred                          bool // the run offered first when the operator picks Container
}

// intelContainer is one container of the analysis toolbar and its runs.
type intelContainer struct {
	Name, Label string
	Selected    bool
	Runs        []intelTarget
}

// Containers groups the listed runs by container, in their listed order.
func (a intelAnalysis) Containers() []intelContainer {
	var out []intelContainer
	for _, t := range a.Targets {
		if len(out) == 0 || out[len(out)-1].Name != t.Container {
			out = append(out, intelContainer{Name: t.Container, Label: t.ContainerLabel})
		}
		c := &out[len(out)-1]
		c.Selected = c.Selected || t.Selected
		c.Runs = append(c.Runs, t)
	}
	return out
}

const intelMaxRefs = 8

// newIntelligencePanel presents v for the investigation of issueType.
// focus describes the focus container from the same pod read; its headline
// and facts are shown only when no rule explains the evidence. A nil v is an
// unavailable diagnosis.
func newIntelligencePanel(v *localDiagnosisView, issueType string, focus investigationPageData, active bool) intelligencePanel {
	p := intelligencePanel{State: "unavailable", OutcomeLabel: "Analysis unavailable", Coverage: "Limited available evidence",
		Observed: focus.FailureHeadline(), Facts: focus.SummaryFacts()}
	if v == nil {
		p.Headline = "Local analysis is not available for this pod"
		return p
	}
	p.Analysis = newIntelAnalysis(v, issueType, focus.ContainerName, active)
	p.Coverage, p.LogStats = coverageOf(v)
	p.Analyzed, p.AnalyzedWhen, p.RunNamed = analyzedRun(v)
	p.LogNotice, p.LogNoticeBad = logNotice(v.Logs, logFindings(v))
	p.LogCoverage, p.LogPartial = logCoverageNotes(v)
	p.Selection = selectionNotes(v)
	switch {
	case !v.Available:
		p.Headline = "Local analysis could not use the collected evidence"
	case !v.Matched:
		p.State, p.OutcomeLabel = "undiagnosed", "No local diagnosis"
		p.Headline = "No local rule explains this state"
	default:
		p.State, p.Outcome, p.OutcomeLabel = "diagnosed", v.Outcome, outcomeLabel(v.Outcome)
		if v.Result.Findings[0].Certainty == investigation.CertaintyConfirmed {
			p.Outcome, p.OutcomeLabel = outcomeConfirmed, "Confirmed"
		}
		p.present(v)
	}
	p.Output = newIntelOutput(v.Logs)
	p.Limits = limitTexts(v.Limits, p.LogNotice != "")
	if slices.ContainsFunc(p.Relations, func(r intelRelation) bool {
		return r.Kind == string(investigation.RelationPossible) || r.Kind == string(investigation.RelationSupported)
	}) {
		// The relationship already says how far the cause is verified.
		p.Limits = slices.DeleteFunc(p.Limits, func(t string) bool { return t == gapTexts[investigation.GapCauseUnverified] })
	}
	return p
}

// present fills the decision and the supporting evidence of a matched
// diagnosis. The engine chose the primary finding, its action, impact and
// recovery check; this only words them.
func (p *intelligencePanel) present(v *localDiagnosisView) {
	ix := newIntelIndex(v.Result)
	statements := map[string]bool{}
	for _, rel := range v.Relations {
		if rel.Statement != "" {
			statements[rel.Statement] = true
		}
	}
	findings := v.Result.Findings
	primary := findings[0]
	p.Headline, p.FromLogs = ix.title(primary), ix.fromLogs(primary)
	p.Summary = ix.brief(primary)
	if p.Summary != primary.Summary {
		p.Detail = primary.Summary
	}
	p.Reported, p.OtherReports = ix.reported(primary), ix.otherReports(primary)
	if primary.Code == investigation.FindingFailuresUnseparated {
		p.Competing, p.OtherReports = p.OtherReports, nil
	}
	shown := []investigation.Finding{primary}
	for _, f := range findings[1:] {
		if statements[f.ID] {
			continue // the relation presents it
		}
		shown = append(shown, f)
		p.Supporting = append(p.Supporting, intelFinding{Title: ix.title(f), Summary: f.Summary, Tag: strengthTag(f.Strength), FromLogs: ix.fromLogs(f), Reported: ix.reported(f)})
	}
	for _, rel := range v.Relations {
		if r, ok := ix.relation(rel); ok {
			p.Relations = append(p.Relations, r)
		}
	}
	var chosen, verified string
	if dec := v.Decision; dec != nil {
		p.Impact, p.ImpactOf = ix.impact(primary, dec.Impact), primary.Target.Container
		p.Caveat = ix.caveat(primary, dec.Impact, v.Relations)
		if a := dec.Action; a != nil {
			action := intelActionOf(*a)
			action.Summary = withoutLocation(action.Summary, p.Headline)
			p.Action, p.ActionLabel, chosen = &action, "Next check", a.Summary
			if dec.ActionKind == string(investigation.ActionRemediation) {
				p.ActionLabel = "Recommended action"
			}
		}
		if dec.Verify != nil {
			p.Verify, verified = dec.Verify.Summary, dec.Verify.Summary
		}
	}
	for _, a := range append(slices.Clone(v.Next), v.Remedy...) {
		if a.Summary != chosen {
			p.OtherChecks = append(p.OtherChecks, intelActionOf(a))
		}
	}
	for _, a := range v.Verify {
		if a.Summary != verified && !slices.Contains(p.OtherVerify, a.Summary) {
			p.OtherVerify = append(p.OtherVerify, a.Summary)
		}
	}
	p.Refs = ix.refs(shown, v.Logs)
}

func intelActionOf(a diagAction) intelAction {
	return intelAction{Summary: a.Summary, Command: a.Command, CommandNote: a.CommandNote}
}

// outcomeConfirmed replaces the engine outcome of a diagnosis whose primary
// finding is confirmed. What else the evidence leaves open stays listed.
const outcomeConfirmed = "diagnosis_confirmed"

func outcomeLabel(o string) string {
	switch investigation.Outcome(o) {
	case investigation.OutcomeSupported:
		return "Supported finding"
	case investigation.OutcomePartial:
		return "Partial diagnosis"
	case investigation.OutcomeInsufficient:
		return "Insufficient evidence"
	}
	return "Diagnosis"
}

// analyzedInit reports that the analyzed run belongs to an init container.
func analyzedInit(v *localDiagnosisView) bool {
	return slices.ContainsFunc(v.Targets, func(t diagLogTarget) bool { return t.Init && t.Container == v.Logs.Container })
}

// analyzedRun names the execution whose log was examined and when it ran or
// ended. named reports that the coverage label ("Kubernetes + previous run
// logs") already identifies the run, because the pod has no other container
// it could belong to; the page then draws only the time.
func analyzedRun(v *localDiagnosisView) (run, when string, named bool) {
	if !v.Logs.Analyzed {
		return "", "", false
	}
	init := analyzedInit(v)
	run = capitalize(v.Logs.Run) + " run of " + containerNoun(v.Logs.Container, init)
	_, when, _ = strings.Cut(v.Logs.RunLabel, " · ")
	named = !init && len(v.notStarted) == 0 &&
		!slices.ContainsFunc(v.Targets, func(t diagLogTarget) bool { return t.Container != v.Logs.Container })
	return run, when, named
}

// coverageOf says which evidence the diagnosis rests on and what the
// examination of a log found. A read that was not examined adds nothing.
func coverageOf(v *localDiagnosisView) (coverage, stats string) {
	if !v.Logs.Analyzed {
		if !v.Available || v.Collect.Status != "complete" {
			return "Limited available evidence", ""
		}
		return "Kubernetes evidence only", ""
	}
	coverage = "Kubernetes + " + v.Logs.Run + " run logs"
	if analyzedInit(v) {
		coverage = "Kubernetes + init container logs"
	}
	stats = countNoun(v.Logs.Lines, "line", "lines") + " examined"
	if c := v.Logs.Coverage; c != nil && c.Gap == gapUncertain {
		stats = "up to " + stats // the segments may repeat records
	}
	if v.Logs.Lines > 0 {
		// A recognized line is a classifier signal; a log finding is what a
		// rule concluded from signals. They are counted apart.
		signals := "no signal recognized"
		if v.Logs.Recognized > 0 {
			signals = countNoun(v.Logs.Recognized, "signal", "signals") + " recognized"
		}
		findings := "no log finding"
		if n := logFindings(v); n > 0 {
			findings = countNoun(n, "log finding", "log findings")
		}
		stats += ", " + signals + " · " + findings
	}
	if v.Logs.Truncated {
		stats += " · bounded read"
	}
	return coverage, stats
}

// logCoverageNotes says what an analysis read of the selected run's log, and
// whether that leaves something out. A read that failed is explained by the
// log notice instead.
func logCoverageNotes(v *localDiagnosisView) (notes []string, partial bool) {
	c := v.Logs.Coverage
	if c == nil || !v.Logs.Analyzed {
		return nil, false
	}
	notes = c.notes()
	if v.Logs.InitBlocking {
		notes = append([]string{"The application is waiting for initialization. The selected init container's " +
			v.Logs.Run + " run was analyzed."}, notes...)
	}
	return notes, !c.Complete || c.StartupMissing > 0
}

// logFindings counts the findings the panel shows that cite the log, a probe
// finding that rests on the probe's logged request among them; a relation's own statement is presented as the relation.
func logFindings(v *localDiagnosisView) int {
	ix, n := newIntelIndex(v.Result), 0
	for _, f := range v.Result.Findings {
		if ix.citesLog(f) && !slices.ContainsFunc(v.Relations, func(r diagRelation) bool { return r.Statement == f.ID }) {
			n++
		}
	}
	return n
}

// logNotice explains a requested analysis that did not interpret the run:
// a failed read is never presented as analyzed, and logs that support no
// finding are never presented as healthy, whether or not the classifier
// recognized signals in them.
func logNotice(l diagLogStatus, findings int) (string, bool) {
	if l.Access != string(investigation.LogsRequested) {
		return "", false
	}
	switch investigation.ReadOutcome(l.Outcome) {
	case investigation.ReadLines:
		switch {
		case findings > 0:
			return "", false
		case l.Recognized == 0:
			return "Logs were examined, but OpsCart recognized no failure it can interpret. That is not evidence of a healthy application.", false
		}
		if s := l.Selection; s != nil && len(asideNotes(*s)) > 0 {
			return strings.Join(asideNotes(*s), " ") + " No failure in the log is presented as a finding. That is not evidence of a healthy application.", false
		}
		return "OpsCart recognized " + countNoun(l.Recognized, "signal", "signals") + " in the log, but none supports a finding it can interpret. That is not evidence of a healthy application.", false
	case investigation.ReadEmpty:
		return "The selected run produced no log output, so there was nothing to analyze.", false
	case investigation.ReadDenied:
		return "Log analysis could not read the logs: access was denied. The Kubernetes diagnosis is unchanged.", true
	case investigation.ReadTimeout:
		return "The log read timed out, so the logs were not analyzed. The Kubernetes diagnosis is unchanged.", true
	case investigation.ReadUnavailable:
		return "Kubernetes retains no log for the selected run, so nothing was analyzed.", true
	case investigation.ReadUnattributed:
		if c := l.Coverage; c != nil {
			return strings.Join(c.notes(), " ") + " Refresh the investigation and analyze again.", true
		}
		return "The container restarted during analysis, so the log could not be attributed to the selected run and was discarded. Refresh the investigation and analyze again.", true
	}
	return "The log read failed, so the logs were not analyzed. The Kubernetes diagnosis is unchanged.", true
}

// newIntelAnalysis offers the runs the backend listed for an active
// finding. The default selection is the analyzed run, else the run a failed
// startup or liveness probe is attributed to have ended, whose log shows why
// the probe failed where the run that replaced it cannot, else the primary
// finding's own run, else the run that best investigates the latest failure
// of the primary finding's container, else any run of that container, else
// the best run of the page's focus container (investigation_focus.go), else
// the best run of any container; the operator can choose any listed run.
func newIntelAnalysis(v *localDiagnosisView, issueType, focus string, active bool) intelAnalysis {
	a := intelAnalysis{Permitted: v.Logs.Permitted, Again: v.Logs.Analyzed, Type: issueType, Namespace: v.Namespace,
		Pod: v.Pod.Name, PodUID: v.Pod.UID, Work: v.Workload.Label}
	subject := focus // the container under investigation
	if v.Primary != nil && v.Primary.Container != "" {
		subject = v.Primary.Container
	}
	switch {
	case !a.Permitted:
		a.Unavailable = "Application log analysis is disabled in this deployment."
		return a
	case !active:
		a.Unavailable = "This finding is not in OpsCart's latest scan, so OpsCart does not read this pod's logs for it."
		return a
	case len(v.Targets) == 0:
		a.Unavailable = "Kubernetes reports no container run with logs yet, so there is nothing to analyze."
		if slices.Contains(v.notStarted, subject) || subject == "" && len(v.notStarted) > 0 {
			a.Unavailable = "No application logs are available because this container has not started."
		}
		return a
	}
	if slices.Contains(v.notStarted, subject) {
		a.NotStarted = "No application logs are available for container " + subject +
			" because it has not started. The logs offered here are from other containers."
	}
	selected := -1
	find := func(match func(diagLogTarget) bool) {
		if selected < 0 {
			selected = slices.IndexFunc(v.Targets, match)
		}
	}
	if v.Logs.Analyzed {
		find(func(t diagLogTarget) bool { return t.Container == v.Logs.Container && t.Run == v.Logs.Run })
	}
	if p := v.Primary; p != nil {
		if killedByProbe(v.Result, p.Container) {
			find(func(t diagLogTarget) bool { return t.Container == p.Container && t.Run == "previous" })
		}
		find(func(t diagLogTarget) bool { return t.Container == p.Container && t.Run == p.Run })
		find(func(t diagLogTarget) bool { return t.Container == p.Container && t.preferred })
		find(func(t diagLogTarget) bool { return t.Container == p.Container })
	}
	if focus != "" {
		find(func(t diagLogTarget) bool { return t.Container == focus && t.preferred })
	}
	find(func(t diagLogTarget) bool { return t.preferred })
	selected = max(selected, 0)
	for i, t := range v.Targets {
		label := t.Container
		if t.Init {
			label += " (init)"
		}
		// The toolbar names the run; when it ended is its tooltip here, and
		// stated by the diagnosis of an analyzed run and by the log viewer.
		run := capitalize(t.Run) + " run"
		a.Targets = append(a.Targets, intelTarget{Label: run, Detail: cmp.Or(t.label, run), Container: t.Container, ContainerLabel: label,
			Run: t.Run, ContainerID: t.ContainerID, Selected: i == selected, Preferred: t.preferred})
	}
	// The toolbar names the container and run beside the button.
	a.Action = "Analyze logs locally"
	if a.Again {
		a.Action = "Analyze again"
	}
	return a
}

// killedByProbe reports that the engine attributes the end of the container's
// previous run to a failed probe, from a Killing event within that run.
func killedByProbe(r investigation.Result, container string) bool {
	return container != "" && slices.ContainsFunc(r.Findings, func(f investigation.Finding) bool {
		return f.Code == investigation.FindingProbeRestart && f.Target.Container == container
	})
}

// intelligenceEndpoint is the local analysis URL for one cluster.
func intelligenceEndpoint(cluster string) string {
	return localAnalysisPath + "?cluster=" + url.QueryEscape(cluster)
}

// Intelligence is the panel of a live workload page.
func (d investigationPageData) Intelligence() intelligencePanel {
	p := newIntelligencePanel(d.LocalDiagnosis, d.IssueType, d, d.FindingActive)
	if d.AISecondOpinion() {
		p.AIHref = d.AITabHref
	}
	return p
}

// IntelligenceEndpoint is where the page requests local log analysis.
func (d investigationPageData) IntelligenceEndpoint() string {
	return intelligenceEndpoint(d.ClusterName)
}

// AISecondOpinion reports that the AI Analysis tab can generate an analysis
// on request; the link only navigates there.
func (d investigationPageData) AISecondOpinion() bool {
	return d.AIAvailable && d.AIConfigured && d.AITabHref != ""
}

// wantsIntelligencePanel reports a local analysis request from the Evidence
// page, which asks for the panel body rather than the JSON view. The request
// fields are the same either way.
func wantsIntelligencePanel(r *http.Request) bool {
	accept, _, _ := strings.Cut(r.Header.Get("Accept"), ",")
	return strings.TrimSpace(accept) == "text/html"
}

// writeIntelligencePanel renders the panel body for an analyzed view with
// the page's template. Its fallback describes the analyzed container from
// the same pod and event read.
func writeIntelligencePanel(w http.ResponseWriter, v *localDiagnosisView, issueType string, ev kubernetesEvidence, container string) {
	focus := investigationPageData{Observation: buildInvestigationObservation(ev.pod, container),
		FailureEvidence: buildFailureEvidence(issueType, ev.pod, container, ev.events, ev.eventsErr == nil, time.Now())}
	var buf bytes.Buffer
	if err := getInvestigationTmpl().ExecuteTemplate(&buf, "inv-intel-body", newIntelligencePanel(v, issueType, focus, true)); err != nil {
		log.Printf("investigation local analysis: panel template: %v", err)
		writeInvestigationLogError(w, http.StatusInternalServerError, "the analysis could not be presented")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}
