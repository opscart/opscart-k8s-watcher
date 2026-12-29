package main

import (
	"context"
	"log"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// localDiagnosisView is the dashboard's view of one unified local
// investigation, for the Evidence page and the explicit local log analysis
// endpoint. It holds codes, structured values, the engine's summaries and
// rendered read-only commands; never log content. Result is the
// authoritative engine result it was built from and is not serialized.
// Evidence collection (Collection, Logs) is reported apart from diagnostic
// certainty (Outcome).
type localDiagnosisView struct {
	Cluster   string          `json:"cluster"`
	Namespace string          `json:"namespace"`
	Workload  diagWorkload    `json:"workload"`
	Pod       diagPod         `json:"pod"`
	Available bool            `json:"available"` // false: the evidence was rejected; Limitations say so
	Matched   bool            `json:"matched"`   // a rule applied
	Outcome   string          `json:"outcome,omitempty"`
	Collect   diagCollection  `json:"collection"`
	Logs      diagLogStatus   `json:"logs"`
	Primary   *diagFinding    `json:"primary,omitempty"`
	Others    []diagFinding   `json:"supporting,omitempty"` // priority order
	Decision  *diagDecision   `json:"decision,omitempty"`
	Relations []diagRelation  `json:"relations,omitempty"`
	Next      []diagAction    `json:"next_checks,omitempty"`
	Remedy    []diagAction    `json:"remediation,omitempty"`
	Verify    []diagAction    `json:"verification,omitempty"`
	Limits    []diagLimit     `json:"limitations,omitempty"`
	Kube      []diagEvidence  `json:"kubernetes_evidence,omitempty"`
	App       []diagEvidence  `json:"application_evidence,omitempty"`
	Targets   []diagLogTarget `json:"log_targets,omitempty"` // runs that may be selected for log analysis

	Result investigation.Result `json:"-"`

	notStarted []string // containers that have never run
}

type diagWorkload struct {
	Kind  string `json:"kind,omitempty"`
	Name  string `json:"name,omitempty"`
	UID   string `json:"uid,omitempty"`
	Label string `json:"label"` // what a log analysis request must echo
}

type diagPod struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// diagCollection is how complete the Kubernetes evidence read was.
type diagCollection struct {
	Status       string `json:"status"` // complete or partial
	Events       bool   `json:"events_available"`
	Observations int    `json:"observations"`
	Omitted      int    `json:"omitted"`
}

// diagLogStatus says whether application logs were requested, readable and
// analyzed, for the one selected run.
type diagLogStatus struct {
	Access      string `json:"access"`    // not_requested, disabled or requested
	Permitted   bool   `json:"permitted"` // local log reads are enabled
	Analyzed    bool   `json:"analyzed"`  // content was examined
	Outcome     string `json:"outcome,omitempty"`
	Container   string `json:"container,omitempty"`
	Run         string `json:"run,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
	Lines       int    `json:"lines,omitempty"`
	Recognized  int    `json:"recognized,omitempty"`
	Omitted     int    `json:"omitted,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
	// RunLabel names the analyzed execution as the log viewer does, with
	// when it ran or ended, so the result stays identifiable after the
	// container restarts and "previous" names another run.
	RunLabel string `json:"run_label,omitempty"`
	// Output is the run's last output when no failure was recognized in it.
	// It exists only in this response.
	Output *diagReported `json:"last_output,omitempty"`
	// Coverage is what the analysis read of the run's available log.
	Coverage *logCoverage `json:"coverage,omitempty"`
	// InitBlocking: the analyzed container is the init container the
	// application waits for.
	InitBlocking bool `json:"init_blocking,omitempty"`
	// How the analysis chose among the failures the log reports, each one
	// presented, and what is left out. Nil when no content was examined.
	Selection *diagSelection `json:"selection,omitempty"`
	Failures  []diagFailure  `json:"failures,omitempty"`
	Omissions *diagOmissions `json:"omissions,omitempty"`
}

// diagDecision is the engine's prioritized reading (investigation.Decision):
// the primary finding, the action that addresses it, the Kubernetes
// findings that show its impact and the recovery check.
type diagDecision struct {
	Finding    string      `json:"finding"`
	Action     *diagAction `json:"action,omitempty"`
	ActionKind string      `json:"action_kind,omitempty"`
	Impact     []string    `json:"impact,omitempty"`
	Verify     *diagAction `json:"verification,omitempty"`
}

type diagFinding struct {
	ID        string   `json:"id"`
	Code      string   `json:"code"`
	Family    string   `json:"family,omitempty"` // Kubernetes family; empty for application and relation findings
	Summary   string   `json:"summary"`
	Basis     string   `json:"basis"`
	Strength  string   `json:"strength"`
	Certainty string   `json:"certainty,omitempty"` // confirmed or probable, when the rule says so
	Container string   `json:"container,omitempty"`
	Run       string   `json:"run,omitempty"`
	Support   []string `json:"support"`
	Limits    []string `json:"limits,omitempty"`
	// Reported is the application's own explanation of the failure the
	// finding restates. It exists only in this response.
	Reported *diagReported `json:"reported_reason,omitempty"`
}

type diagRelation struct {
	Kubernetes  string `json:"kubernetes_finding"`
	Application string `json:"application_finding"`
	Kind        string `json:"relationship"`
	Statement   string `json:"statement,omitempty"`
	Gap         string `json:"gap,omitempty"`
}

type diagAction struct {
	Code        string   `json:"code"`
	Summary     string   `json:"summary"`
	Findings    []string `json:"findings,omitempty"`
	Command     string   `json:"command,omitempty"`
	CommandNote string   `json:"command_note,omitempty"`
	Limits      []string `json:"limits,omitempty"`
}

type diagLimit struct {
	Code    string   `json:"code"`
	Support []string `json:"support,omitempty"`
}

type diagEvidence struct {
	ID          string `json:"id"`
	Code        string `json:"code"`
	Source      string `json:"source"`
	Strength    string `json:"strength"`
	Container   string `json:"container,omitempty"`
	Run         string `json:"run,omitempty"`
	ContainerID string `json:"container_id,omitempty"`
}

type diagLogTarget struct {
	Container   string `json:"container"`
	Init        bool   `json:"init,omitempty"`
	Run         string `json:"run"` // current or previous
	ContainerID string `json:"container_id"`
	// preferred marks the container's run that best investigates its latest
	// failure (preferredRun); the panel selects it by default.
	preferred bool
	// label names the run as the log viewer does: run, and when it ran or
	// ended (containerRun.Label).
	label string
}

// pageLocalDiagnosis is the Kubernetes-only local investigation of the
// Evidence page: it reuses the pod and events the page already read, reads
// no log and makes no request. A rejected Case is logged by its fixed reason
// and shown as unavailable; it never fails the page.
func (srv *server) pageLocalDiagnosis(cluster string, pod *corev1.Pod, id ownership.Identity,
	events []corev1.Event, eventsErr error, collectedAt time.Time) *localDiagnosisView {
	access := investigation.LogsDisabled
	if srv.permitsLocalLogReads() {
		access = investigation.LogsNotRequested
	}
	ev := kubernetesEvidence{pod: pod, events: events, eventsErr: eventsErr, collectedAt: collectedAt}
	d, err := diagnoseCombined(context.Background(), investigationSubject(cluster, pod, id), ev, access, nil, time.Now().UTC())
	view := srv.localView(cluster, pod, id, ev, d, access)
	if err != nil {
		log.Printf("investigation: local diagnosis unavailable for %s/%s: %v", pod.Namespace, pod.Name, err)
		view.Available, view.Limits = false, []diagLimit{{Code: string(investigation.GapUnsupported)}}
	}
	return view
}

// localView presents a combined diagnosis. Commands name the cluster's
// kubeconfig context only through the dashboard's mapping.
func (srv *server) localView(cluster string, pod *corev1.Pod, id ownership.Identity, ev kubernetesEvidence,
	d combinedDiagnosis, access investigation.LogAccess) *localDiagnosisView {
	label, _ := investigationIdentityLabels(id, pod.Name)
	subject := investigationSubject(cluster, pod, id)
	v := &localDiagnosisView{Cluster: cluster, Namespace: pod.Namespace, Available: true,
		Workload: diagWorkload{Kind: subject.WorkloadKind, Name: subject.WorkloadName, UID: subject.WorkloadUID, Label: label},
		Pod:      diagPod{Name: pod.Name, UID: string(pod.UID)},
		Collect: diagCollection{Status: "complete", Events: ev.eventsErr == nil,
			Observations: len(d.Case.Evidence), Omitted: d.Omitted},
		Logs:    diagLogStatus{Access: string(access), Permitted: srv.permitsLocalLogReads()},
		Targets: localLogTargets(pod), Matched: d.Local.Matched, Result: d.Local.Result}
	if ev.eventsErr != nil || d.Omitted > 0 {
		v.Collect.Status = "partial"
	}
	for _, r := range d.Reads {
		v.Logs.Outcome, v.Logs.Container, v.Logs.Run = string(r.Outcome), r.Target.Container, runName(r.Target.Recency)
		v.Logs.ContainerID, v.Logs.Lines, v.Logs.Recognized = r.Target.Run.ContainerID, r.Lines, r.Recognized
		v.Logs.Omitted, v.Logs.Truncated = r.Omitted, r.Truncated
		v.Logs.Analyzed = r.Outcome == investigation.ReadLines || r.Outcome == investigation.ReadEmpty
		v.Logs.RunLabel = executionLabel(pod, r.Target)
		if out := r.Output; out.State != investigation.ReasonUnknown {
			v.Logs.Output = &diagReported{State: string(out.State), Text: out.Text, Truncated: out.Truncated, Redacted: out.Redacted}
		}
	}
	v.Logs.Coverage = d.Coverage
	v.Logs.Selection, v.Logs.Failures, v.Logs.Omissions = newDiagSelection(d)
	if blocking, _ := blockingInitContainer(pod); blocking != nil {
		v.Logs.InitBlocking = blocking.Name == v.Logs.Container
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		if _, status, _ := focusedLogTarget(pod, c.Name); neverRan(status) {
			v.notStarted = append(v.notStarted, c.Name)
		}
	}
	if !d.Local.Matched {
		return v
	}
	r := d.Local.Result
	v.Outcome = string(r.Outcome)
	for i, f := range r.Findings {
		lf := diagFinding{ID: f.ID, Code: string(f.Code), Summary: f.Summary, Basis: string(f.Basis),
			Strength: string(f.Strength), Certainty: string(f.Certainty), Container: f.Target.Container, Run: runName(f.Target.Recency),
			Support: slices.Clone(f.Support), Limits: gapCodes(f.Limits)}
		if family, ok := investigation.FindingFamily(f.Code); ok {
			lf.Family = string(family)
		}
		lf.Reported = reportedReason(r, f)
		if i == 0 {
			v.Primary = &lf
		} else {
			v.Others = append(v.Others, lf)
		}
	}
	for _, rel := range d.Local.Relations {
		v.Relations = append(v.Relations, diagRelation{Kubernetes: rel.Kubernetes, Application: rel.Application,
			Kind: string(rel.Kind), Statement: rel.Statement, Gap: string(rel.Gap)})
	}
	actions := make([]diagAction, len(r.Recommendations))
	for i, a := range r.Recommendations {
		la := diagAction{Code: string(a.Code), Summary: a.Summary, Findings: slices.Clone(a.Findings), Limits: gapCodes(a.Limits)}
		if cmd, ok := srv.investigationCommand(cluster, a.Command); ok {
			la.Command, la.CommandNote = cmd.Text, cmd.Note
		}
		actions[i] = la
		switch a.Kind {
		case investigation.ActionNextCheck:
			v.Next = append(v.Next, la)
		case investigation.ActionRemediation:
			v.Remedy = append(v.Remedy, la)
		default:
			v.Verify = append(v.Verify, la)
		}
	}
	if dec := d.Local.Decision; dec.Finding != "" {
		v.Decision = &diagDecision{Finding: dec.Finding, Impact: slices.Clone(dec.Impact)}
		if dec.Action >= 0 {
			v.Decision.Action, v.Decision.ActionKind = &actions[dec.Action], string(r.Recommendations[dec.Action].Kind)
		}
		if dec.Verify >= 0 {
			v.Decision.Verify = &actions[dec.Verify]
		}
	}
	v.Limits = resultLimits(r)
	for _, o := range r.Evidence {
		e := diagEvidence{ID: o.ID, Code: string(o.Code), Source: string(o.Source), Strength: string(o.Strength),
			Container: o.Target.Container, Run: runName(o.Target.Recency), ContainerID: o.Target.Run.ContainerID}
		if o.Source == investigation.SourceContainerLog {
			v.App = append(v.App, e)
		} else {
			v.Kube = append(v.Kube, e)
		}
	}
	return v
}

// executionLabel names the execution a read served as the log viewer
// names it now: "Previous run · exited <time> with code 1". It is empty
// when the pod status no longer reports that execution.
func executionLabel(pod *corev1.Pod, t investigation.Target) string {
	_, status, found := focusedLogTarget(pod, t.Container)
	if !found || status == nil || t.Run.ContainerID == "" {
		return ""
	}
	for _, previous := range []bool{false, true} {
		if id, err := selectedRun(status, previous); err == nil && id == t.Run.ContainerID {
			return runLabel(status, previous)
		}
	}
	return ""
}

func runName(r investigation.Recency) string {
	switch r {
	case investigation.RecencyCurrent:
		return "current"
	case investigation.RecencyPrevious:
		return "previous"
	}
	return ""
}

func gapCodes(gaps []investigation.Gap) []string {
	var out []string
	for _, g := range gaps {
		if !slices.Contains(out, string(g.Code)) {
			out = append(out, string(g.Code))
		}
	}
	return out
}

// resultLimits lists every limitation once by code and support: the result's
// gaps, then each finding's and recommendation's limits.
func resultLimits(r investigation.Result) []diagLimit {
	lists := [][]investigation.Gap{r.Gaps}
	for _, f := range r.Findings {
		lists = append(lists, f.Limits)
	}
	for _, a := range r.Recommendations {
		lists = append(lists, a.Limits)
	}
	var out []diagLimit
	for _, list := range lists {
		for _, g := range list {
			l := diagLimit{Code: string(g.Code), Support: slices.Clone(g.Support)}
			if !slices.ContainsFunc(out, func(x diagLimit) bool { return x.Code == l.Code && slices.Equal(x.Support, l.Support) }) {
				out = append(out, l)
			}
		}
	}
	return out
}
