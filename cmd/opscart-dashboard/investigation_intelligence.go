package main

import (
	"bytes"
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

// intelligencePanel is one rendering of the panel body.
type intelligencePanel struct {
	State        string // diagnosed, undiagnosed or unavailable
	Outcome      string // the engine outcome, for styling
	OutcomeLabel string
	Coverage     string
	Analyzed     string // which run's log was examined, and how much
	LogNotice    string // a requested read that yielded nothing to interpret
	LogNoticeBad bool   // the read failed rather than yielded nothing
	Headline     string
	Summary      string
	FromLogs     bool
	Observed     string   // undiagnosed: what Kubernetes reports for the focus container
	Facts        []string // and the observation's own statements
	Supporting   []intelFinding
	More         []intelFinding
	Relations    []intelRelation
	Next         *intelAction
	MoreNext     []intelAction
	Fixes        []intelAction
	Verify       []intelAction
	Limits       []string
	Refs         []intelRef
	Analysis     intelAnalysis
}

type intelFinding struct {
	Title    string
	Summary  string
	Tag      string // how the evidence stands, when not simply observed
	FromLogs bool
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
	Targets                            []intelTarget
}

type intelTarget struct {
	Label, Container, Run, ContainerID string
	Selected                           bool
}

const (
	intelVisibleFindings = 2
	intelMaxRefs         = 8
)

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
	p.Analysis = newIntelAnalysis(v, issueType, active)
	p.Coverage, p.Analyzed = coverageOf(v)
	p.LogNotice, p.LogNoticeBad = logNotice(v.Logs, logFindings(v))
	switch {
	case !v.Available:
		p.Headline = "Local analysis could not use the collected evidence"
	case !v.Matched:
		p.State, p.OutcomeLabel = "undiagnosed", "No local diagnosis"
		p.Headline = "No local rule explains this state"
	default:
		p.State, p.Outcome, p.OutcomeLabel = "diagnosed", v.Outcome, outcomeLabel(v.Outcome)
		p.present(v)
	}
	p.Limits = limitTexts(v.Limits, p.LogNotice != "")
	if slices.ContainsFunc(p.Relations, func(r intelRelation) bool { return r.Kind == string(investigation.RelationPossible) }) {
		// The possible relationship already says the cause is unverified.
		p.Limits = slices.DeleteFunc(p.Limits, func(t string) bool { return t == gapTexts[investigation.GapCauseUnverified] })
	}
	return p
}

// present fills the findings, relations and actions of a matched diagnosis.
func (p *intelligencePanel) present(v *localDiagnosisView) {
	ix := newIntelIndex(v.Result)
	statements := map[string]bool{}
	for _, rel := range v.Relations {
		if rel.Statement != "" {
			statements[rel.Statement] = true
		}
	}
	var shown []investigation.Finding
	var items []intelFinding
	for i, f := range v.Result.Findings {
		if statements[f.ID] {
			continue // the relation presents it
		}
		shown = append(shown, f)
		if i == 0 {
			p.Headline, p.Summary, p.FromLogs = ix.title(f), f.Summary, ix.fromLogs(f)
			continue
		}
		items = append(items, intelFinding{Title: ix.title(f), Summary: f.Summary, Tag: strengthTag(f.Strength), FromLogs: ix.fromLogs(f)})
	}
	// What the logs revealed leads the additional findings; the engine's
	// order holds within each source.
	slices.SortStableFunc(items, func(a, b intelFinding) int {
		switch {
		case a.FromLogs == b.FromLogs:
			return 0
		case a.FromLogs:
			return -1
		}
		return 1
	})
	for _, item := range items {
		if len(p.Supporting) < intelVisibleFindings {
			p.Supporting = append(p.Supporting, item)
		} else {
			p.More = append(p.More, item)
		}
	}
	for _, rel := range v.Relations {
		if r, ok := ix.relation(rel); ok {
			p.Relations = append(p.Relations, r)
		}
	}
	if len(v.Next) > 0 {
		first := intelActionOf(v.Next[0])
		p.Next = &first
		for _, a := range v.Next[1:] {
			p.MoreNext = append(p.MoreNext, intelActionOf(a))
		}
	}
	for _, a := range v.Remedy {
		p.Fixes = append(p.Fixes, intelActionOf(a))
	}
	for _, a := range v.Verify {
		if !slices.ContainsFunc(p.Verify, func(x intelAction) bool { return x.Summary == a.Summary }) {
			p.Verify = append(p.Verify, intelActionOf(a))
		}
	}
	p.Refs = ix.refs(shown, v.Logs)
}

func intelActionOf(a diagAction) intelAction {
	return intelAction{Summary: a.Summary, Command: a.Command, CommandNote: a.CommandNote}
}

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

// coverageOf says which evidence the diagnosis rests on, and which run's
// log was examined. A read that was not examined adds nothing.
func coverageOf(v *localDiagnosisView) (string, string) {
	if !v.Logs.Analyzed {
		if !v.Available || v.Collect.Status != "complete" {
			return "Limited available evidence", ""
		}
		return "Kubernetes evidence only", ""
	}
	init := slices.ContainsFunc(v.Targets, func(t diagLogTarget) bool { return t.Init && t.Container == v.Logs.Container })
	coverage := "Kubernetes + " + v.Logs.Run + " run logs"
	if init {
		coverage = "Kubernetes + init container logs"
	}
	analyzed := capitalize(v.Logs.Run) + " run of " + containerNoun(v.Logs.Container, init) + " · " +
		countNoun(v.Logs.Lines, "line", "lines") + " examined"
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
		analyzed += ", " + signals + " · " + findings
	}
	if v.Logs.Truncated {
		analyzed += " · bounded read"
	}
	return coverage, analyzed
}

// logFindings counts the findings the panel shows that cite application
// log evidence; a relation's own statement is presented as the relation.
func logFindings(v *localDiagnosisView) int {
	ix, n := newIntelIndex(v.Result), 0
	for _, f := range v.Result.Findings {
		if ix.fromLogs(f) && !slices.ContainsFunc(v.Relations, func(r diagRelation) bool { return r.Statement == f.ID }) {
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
		return "The container restarted during analysis, so the log could not be attributed to the selected run and was discarded. Refresh the investigation and analyze again.", true
	}
	return "The log read failed, so the logs were not analyzed. The Kubernetes diagnosis is unchanged.", true
}

// newIntelAnalysis offers the runs the backend listed for an active
// finding. The default selection is the analyzed run, else the primary
// finding's own run, else the run that best investigates the latest failure
// of the primary finding's container, else any run of that container, else
// the best run of any container; the operator can choose any listed run.
func newIntelAnalysis(v *localDiagnosisView, issueType string, active bool) intelAnalysis {
	a := intelAnalysis{Permitted: v.Logs.Permitted, Again: v.Logs.Analyzed, Type: issueType, Namespace: v.Namespace,
		Pod: v.Pod.Name, PodUID: v.Pod.UID, Work: v.Workload.Label}
	switch {
	case !a.Permitted:
		a.Unavailable = "Application log analysis is disabled in this deployment."
		return a
	case !active:
		a.Unavailable = "This finding is not in OpsCart's latest scan, so OpsCart does not read this pod's logs for it."
		return a
	case len(v.Targets) == 0:
		a.Unavailable = "Kubernetes reports no container run with logs yet, so there is nothing to analyze."
		return a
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
		find(func(t diagLogTarget) bool { return t.Container == p.Container && t.Run == p.Run })
		find(func(t diagLogTarget) bool { return t.Container == p.Container && t.preferred })
		find(func(t diagLogTarget) bool { return t.Container == p.Container })
	}
	find(func(t diagLogTarget) bool { return t.preferred })
	selected = max(selected, 0)
	for i, t := range v.Targets {
		label := t.Container
		if t.Init {
			label += " (init)"
		}
		a.Targets = append(a.Targets, intelTarget{Label: label + " · " + t.Run + " run", Container: t.Container,
			Run: t.Run, ContainerID: t.ContainerID, Selected: i == selected})
	}
	switch t := v.Targets[selected]; {
	case a.Again:
		a.Action = "Analyze again"
	case len(v.Targets) > 1:
		a.Action = "Analyze logs locally"
	case t.Init:
		a.Action = "Analyze init container logs locally"
	default:
		a.Action = "Analyze " + t.Run + " logs locally"
	}
	return a
}

// intelligenceEndpoint is the local analysis URL for one cluster.
func intelligenceEndpoint(cluster string) string {
	return localAnalysisPath + "?cluster=" + url.QueryEscape(cluster)
}

// Intelligence is the panel of a live workload page.
func (d investigationPageData) Intelligence() intelligencePanel {
	return newIntelligencePanel(d.LocalDiagnosis, d.IssueType, d, d.FindingActive)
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
