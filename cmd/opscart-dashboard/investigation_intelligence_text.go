package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Compact display text for OpsCart Intelligence. Titles and labels come
// from engine codes and the structured values of cited observations; a code
// without its own wording falls back to a neutral one. Nothing here decides
// what a finding means: the engine's Summary stays the explanation.

// intelIndex resolves a result's observations by ID.
type intelIndex struct {
	obs   map[string]investigation.Observation
	inits map[string]bool // containers the pod specification runs as init containers
	byID  map[string]investigation.Finding
}

func newIntelIndex(r investigation.Result) intelIndex {
	ix := intelIndex{obs: map[string]investigation.Observation{}, inits: map[string]bool{}, byID: map[string]investigation.Finding{}}
	for _, o := range r.Evidence {
		ix.obs[o.ID] = o
		if o.Code == investigation.CodeInitContainer {
			ix.inits[o.Target.Container] = true
		}
	}
	for _, f := range r.Findings {
		ix.byID[f.ID] = f
	}
	return ix
}

// cited is the first observation f cites with one of codes.
func (ix intelIndex) cited(f investigation.Finding, codes ...investigation.Code) (investigation.Observation, bool) {
	for _, id := range f.Support {
		if o, ok := ix.obs[id]; ok && slices.Contains(codes, o.Code) {
			return o, true
		}
	}
	return investigation.Observation{}, false
}

// fromLogs reports a finding about what the application logged. A probe
// finding stays Kubernetes' own when the log merely shows the probe's request.
func (ix intelIndex) fromLogs(f investigation.Finding) bool {
	return slices.ContainsFunc(f.Support, func(id string) bool {
		return ix.obs[id].Source == investigation.SourceContainerLog && ix.obs[id].Code != investigation.CodeProbeRequestLogged
	})
}

// citesLog reports a finding that cites anything read from a log.
func (ix intelIndex) citesLog(f investigation.Finding) bool {
	return slices.ContainsFunc(f.Support, func(id string) bool { return ix.obs[id].Source == investigation.SourceContainerLog })
}

func (ix intelIndex) noun(container string) string {
	return containerNoun(container, ix.inits[container])
}

// title is a finding's compact heading, led by its certainty when the rule
// states one.
func (ix intelIndex) title(f investigation.Finding) string {
	switch text := ix.heading(f); f.Certainty {
	case investigation.CertaintyConfirmed:
		return "Confirmed: " + text
	case investigation.CertaintyProbable:
		return "Probable: " + text
	default:
		return text
	}
}

func (ix intelIndex) heading(f investigation.Finding) string {
	who := capitalize(ix.noun(f.Target.Container))
	status := func(codes ...investigation.Code) string {
		if o, ok := ix.cited(f, codes...); ok && o.Status > 0 {
			return fmt.Sprintf(" (HTTP %d)", o.Status)
		}
		return ""
	}
	probe := func(codes ...investigation.Code) string {
		if o, ok := ix.cited(f, codes...); ok {
			return probeKindWord(o.Code)
		}
		return "probe"
	}
	switch f.Code {
	case investigation.FindingReadinessFailing:
		if _, running := ix.cited(f, investigation.CodeRunningUnready); running {
			return "Running but failing readiness" + status(investigation.CodeProbeFailed)
		}
		return "Readiness probe failing" + status(investigation.CodeProbeFailed)
	case investigation.FindingLivenessFailing:
		return "Liveness probe failing" + status(investigation.CodeLivenessFailed)
	case investigation.FindingStartupFailing:
		return "Startup probe failing" + status(investigation.CodeStartupFailed)
	case investigation.FindingProbeEarlier:
		codes := []investigation.Code{investigation.CodeProbeFailed, investigation.CodeLivenessFailed, investigation.CodeStartupFailed}
		return "Earlier " + probe(codes...) + " failure" + status(codes...) + ", before the latest run"
	case investigation.FindingProbeRestart:
		if f.Certainty == investigation.CertaintyProbable {
			return ix.probeLoopTitle(f)
		}
		return who + " restarted after a failing " + probe(investigation.CodeLivenessFailed, investigation.CodeStartupFailed)
	case investigation.FindingExitNonZero:
		if o, ok := ix.cited(f, investigation.CodeContainerTerminated); ok && o.Detail.ExitCodeKnown {
			return fmt.Sprintf("%s exits with code %d", who, o.Detail.ExitCode)
		}
		return who + " exits with an error"
	case investigation.FindingExitsSuccessfully:
		if o, ok := ix.cited(f, investigation.CodeRestartPolicy); ok && o.Detail.Reason == "Always" {
			return who + " exits with code 0 under restartPolicy Always"
		}
		return who + " exits with code 0"
	case investigation.FindingSignalTermination:
		if o, ok := ix.cited(f, investigation.CodeContainerTerminated); ok && o.Detail.Signal > 0 {
			return fmt.Sprintf("%s terminated by signal %d", who, o.Detail.Signal)
		}
		return who + " terminated by a signal"
	case investigation.FindingStartFailed:
		return who + " failed to start"
	case investigation.FindingTerminatedUnknown:
		return who + " terminated for an unreported reason"
	case investigation.FindingRestartBackoff:
		return who + " in CrashLoopBackOff"
	case investigation.FindingWaitingOnInit:
		return "Application containers wait for an init container"
	case investigation.FindingTokenRejected:
		return "Token acquisition rejected" + status(investigation.CodeRequestFailed)
	case investigation.FindingTokenExpiryReported:
		return "Token acquisition rejected; the application reports expiry" + status(investigation.CodeRequestFailed)
	case investigation.FindingRouteRejected:
		if o, ok := ix.cited(f, investigation.CodeRequestFailed); ok && o.Detail.Method != "" && o.Detail.Path != "" {
			return fmt.Sprintf("Outbound %s %s returned HTTP %d", o.Detail.Method, o.Detail.Path, o.Status)
		}
		return "Outbound request rejected" + status(investigation.CodeRequestFailed)
	case investigation.FindingRouteMismatch:
		return "Outbound route differs from the declared route"
	case investigation.FindingSameRun:
		return "Failures in the same run"
	case investigation.FindingApplicationFailure:
		if o, ok := ix.cited(f, investigation.CodeEnvironmentKey); ok && f.Certainty != "" {
			return o.Detail.Key + " is not set on " + ix.noun(f.Target.Container)
		}
		if o, ok := ix.cited(f, investigation.CodeApplicationFailure); ok {
			return failureTitle(o.Detail)
		}
		return "Application reported a failure"
	case investigation.FindingFailuresUnseparated:
		return "Several failures reported; none is shown to lead"
	case investigation.FindingFailureConflicting:
		return "Conflicting reports of one request"
	case investigation.FindingUnschedulable:
		// The scheduler's report is not a lookup: the title says whose
		// statement it is.
		if o, ok := ix.cited(f, investigation.CodeSchedulingBlocker); ok && o.Detail.Reason == investigation.BlockerClaimNotFound {
			return "Referenced PersistentVolumeClaim not found (scheduler report)"
		}
		return "Pod cannot be scheduled"
	case investigation.FindingVolumeMount:
		return "Volume mount failing"
	case investigation.FindingVolumeAttach:
		return "Volume attach failing"
	case investigation.FindingClaimNotFound:
		return "PersistentVolumeClaim not found"
	case investigation.FindingClaimUnknown:
		return "PersistentVolumeClaim existence unknown"
	case investigation.FindingOOMKilled:
		return who + " OOMKilled"
	case investigation.FindingSigkill:
		return who + " killed without an OOM report"
	case investigation.FindingNodeMemoryPressure:
		return "Node under memory pressure"
	case investigation.FindingEvicted:
		return "Pod evicted"
	case investigation.FindingImagePull:
		return "Image pull failing"
	case investigation.FindingImageInvalid:
		return "Image reference invalid"
	case investigation.FindingConfigMissing:
		return "Configuration reference missing"
	case investigation.FindingConfigError:
		return "Container configuration error"
	case investigation.FindingCreateError:
		return who + " could not be created"
	}
	return "Diagnostic finding"
}

// failureTitle names an application-reported failure by the most specific
// structure it carries: the condition it states about a named subject
// ("Messaging entity could not be found"), else the exception and its code
// location ("Python TypeError at check.py:3"). It says what the
// application reported, not what caused the incident.
func failureTitle(d investigation.Detail) string {
	f, name := d.Failure, simpleTypeName(d.Exception)
	with := func(title string) string {
		if name == "" {
			return title
		}
		return title + ": " + name
	}
	words, conditioned := conditionWords[f.Condition]
	switch {
	case f.Disposition == investigation.DispositionSimulated:
		return with("Simulated failure reported")
	case conditioned && f.Subject != "":
		return capitalize(strings.ReplaceAll(f.Subject, "_", " ")) + " " + words[0]
	case name != "" && d.File != "":
		title := strings.TrimSpace(runtimeName(f.Format)+" "+name) + " at " + d.File
		if d.Line > 0 {
			title += fmt.Sprintf(":%d", d.Line)
		}
		return title
	case f.Phase == investigation.PhaseStartup:
		return with("Application startup failed")
	case f.Kind == investigation.KindPanic:
		return "Application panicked"
	case f.Kind == investigation.KindFatal:
		return "Fatal runtime error reported"
	case f.Uncaught && name != "":
		return "Unhandled " + name
	case name != "":
		return "Application reported " + name
	}
	if verb, object, _ := strings.Cut(d.Operation, "_"); verb != "" {
		return strings.TrimSpace("Application failed to " + verb + " " + strings.ReplaceAll(object, "_", " "))
	}
	return "Application reported an error"
}

// runtimeName names the runtime whose report format was read.
func runtimeName(f investigation.FailureFormat) string {
	switch f {
	case investigation.FormatPython:
		return "Python"
	case investigation.FormatJVM:
		return "Java"
	case investigation.FormatDotNet:
		return ".NET"
	case investigation.FormatGo:
		return "Go"
	case investigation.FormatNode:
		return "Node.js"
	}
	return ""
}

// simpleTypeName drops a type's package or namespace.
func simpleTypeName(t string) string {
	if i := strings.LastIndexAny(t, ".+"); i >= 0 && i < len(t)-1 {
		return t[i+1:]
	}
	return t
}

// relation presents one engine relation by its kind. A possible relation
// says where both were observed and that the cause is unverified; it never
// becomes causal here.
func (ix intelIndex) relation(rel diagRelation) (intelRelation, bool) {
	k, kok := ix.byID[rel.Kubernetes]
	a, aok := ix.byID[rel.Application]
	if !kok || !aok {
		return intelRelation{}, false
	}
	r := intelRelation{Kind: rel.Kind, About: ix.title(k) + " · " + ix.title(a)}
	switch investigation.Relationship(rel.Kind) {
	case investigation.RelationPossible:
		r.Label = "Possible relationship"
		r.Text = "Both failures were observed in the " + runWord(a.Target.Recency) + " of " + ix.noun(a.Target.Container) +
			". Whether one caused the other is not verified."
	case investigation.RelationSupported:
		r.Label = "Supported link"
		r.Text = "The failure went unhandled in the " + runWord(a.Target.Recency) + " of " + ix.noun(a.Target.Container) +
			", which then exited with an error. This supports the failure as the reason for the exit."
	case investigation.RelationEstablished:
		r.Label = "Related by evidence"
		r.Text = "OpsCart's collected evidence connects these findings."
	case investigation.RelationIndependent:
		r.Label = "Separate findings"
		switch investigation.GapCode(rel.Gap) {
		case investigation.GapOtherContainer:
			r.Text = "They concern different containers, so they are treated separately."
		case investigation.GapPreviousRun:
			r.Text = "They concern different runs of the container, so they are treated separately."
		default:
			r.Text = "They are treated separately."
		}
	default:
		return intelRelation{}, false
	}
	return r, true
}

// refs labels the observations the shown findings cite, and the examined
// log, each linked to the section that shows it.
func (ix intelIndex) refs(findings []investigation.Finding, logs diagLogStatus) []intelRef {
	var out []intelRef
	add := func(r intelRef) {
		if r.Label != "" && len(out) < intelMaxRefs && !slices.ContainsFunc(out, func(x intelRef) bool { return x.Label == r.Label }) {
			out = append(out, r)
		}
	}
	for _, f := range findings {
		for _, id := range f.Support {
			if o, ok := ix.obs[id]; ok {
				add(evidenceRef(o))
			}
		}
	}
	if logs.Analyzed {
		add(intelRef{Label: capitalize(logs.Run) + " container log", Href: "#container-logs", Container: logs.Container, Run: logs.Run})
	}
	return out
}

// evidenceRef labels one observation from its code and structured values.
func evidenceRef(o investigation.Observation) intelRef {
	d := o.Detail
	r := intelRef{Href: sectionOf(o.Source)}
	switch o.Code {
	case investigation.CodeContainerTerminated:
		switch {
		case d.Reason == "OOMKilled":
			r.Label = "OOMKilled"
		case d.ExitCodeKnown:
			r.Label = fmt.Sprintf("Exit code %d", d.ExitCode)
		case d.Signal > 0:
			r.Label = fmt.Sprintf("Signal %d", d.Signal)
		default:
			r.Label = "Termination"
		}
	case investigation.CodeContainerWaiting:
		r.Label = d.Reason
	case investigation.CodeRunningUnready:
		r.Label = "Running, not ready"
	case investigation.CodeRunningReady:
		r.Label = "Running and ready"
	case investigation.CodeProbeFailed, investigation.CodeLivenessFailed, investigation.CodeStartupFailed:
		r.Label = capitalize(probeKindWord(o.Code))
		if o.Status > 0 {
			r.Label = strings.TrimSuffix(r.Label, " probe") + fmt.Sprintf(" HTTP %d", o.Status)
		}
	case investigation.CodeProbeConfigured:
		r.Label = capitalize(d.Probe.Kind) + " probe settings"
	case investigation.CodeRestartPolicy:
		r.Label = "restartPolicy " + d.Reason
	case investigation.CodeProbeRequestLogged:
		r.Label = "Probe request in the log"
		if o.Status > 0 {
			r.Label = fmt.Sprintf("Logged %s HTTP %d", d.Path, o.Status)
		}
	case investigation.CodeEnvironmentKey:
		r.Label = "Container environment"
	case investigation.CodeRequestFailed:
		switch {
		case d.Method != "" && d.Path != "":
			r.Label = fmt.Sprintf("%s %s HTTP %d", d.Method, d.Path, o.Status)
		case d.Operation != "":
			r.Label = fmt.Sprintf("%s HTTP %d", d.Operation, o.Status)
		default:
			r.Label = fmt.Sprintf("Request HTTP %d", o.Status)
		}
	case investigation.CodeApplicationFailure:
		r.Label = "Reported failure"
		if d.Exception != "" {
			r.Label = simpleTypeName(d.Exception)
		}
		if d.File != "" && d.Line > 0 {
			r.Label += fmt.Sprintf(" at %s:%d", d.File, d.Line)
		}
	case investigation.CodeExpirySimulated:
		r.Label = "Simulated expiry"
	case investigation.CodeExpiryReported:
		r.Label = "Expiry reported"
	case investigation.CodePodUnscheduled:
		r.Label = "Not scheduled"
	case investigation.CodeSchedulingFailed:
		r.Label = "FailedScheduling"
	case investigation.CodeSchedulingBlocker:
		r.Label = "Scheduler blocker"
		if d.Resource.Kind != "" && d.Resource.Name != "" {
			r.Label = d.Resource.Kind + " " + d.Resource.Name
		}
	case investigation.CodeImagePullFailed:
		r.Label = "Image pull error"
	case investigation.CodeConfigMissing:
		r.Label = "Missing reference"
		if d.Resource.Kind != "" && d.Resource.Name != "" {
			r.Label = "Missing " + d.Resource.Kind + " " + d.Resource.Name
		}
	case investigation.CodeVolumeFailed:
		r.Label = d.Reason
	case investigation.CodeNodePressure:
		r.Label = "Node pressure"
	case investigation.CodePodEvicted:
		r.Label = "Evicted"
	case investigation.CodeProbeRestart:
		r.Label = "Probe restart"
	case investigation.CodeContainerSpec, investigation.CodeInitContainer, investigation.CodeLogRead,
		investigation.CodeEventLookupFailed:
		return intelRef{} // context, not evidence of the failure
	}
	if r.Label == "" {
		r.Label = sourceWord(o.Source)
	}
	if o.Source == investigation.SourceContainerLog {
		r.Container, r.Run = o.Target.Container, runName(o.Target.Recency)
	}
	if r.Href == "" {
		return intelRef{}
	}
	return r
}

// sectionOf is the Evidence page section that shows a source's data.
func sectionOf(s investigation.Source) string {
	switch s {
	case investigation.SourcePodStatus:
		return "#inv-observe-title"
	case investigation.SourceKubeletEvent, investigation.SourceClusterEvent:
		return "#inv-events-title"
	case investigation.SourceConfig:
		return "#inv-spec-title"
	case investigation.SourceContainerLog:
		return "#container-logs"
	case investigation.SourceResource:
		return "#related-resources"
	}
	return ""
}

func sourceWord(s investigation.Source) string {
	switch s {
	case investigation.SourcePodStatus:
		return "Pod status"
	case investigation.SourceKubeletEvent, investigation.SourceClusterEvent:
		return "Kubernetes event"
	case investigation.SourceConfig:
		return "Pod configuration"
	case investigation.SourceContainerLog:
		return "Container log"
	case investigation.SourceResource:
		return "Related resource"
	}
	return ""
}

func probeKindWord(c investigation.Code) string {
	switch c {
	case investigation.CodeLivenessFailed:
		return "liveness probe"
	case investigation.CodeStartupFailed:
		return "startup probe"
	case investigation.CodeProbeFailed:
		return "readiness probe"
	}
	return "probe"
}

// strengthTag marks evidence that is not Kubernetes' own observation.
func strengthTag(s investigation.Strength) string {
	switch s {
	case investigation.StrengthReported:
		return "Reported by the application"
	case investigation.StrengthSimulated:
		return "Simulated"
	case investigation.StrengthDocumented:
		return "Documented"
	case investigation.StrengthCorrelated:
		return "Correlated"
	}
	return ""
}

// gapTexts are the limitations operators need explained. A code without an
// entry is still a limitation and keeps a neutral sentence.
var gapTexts = map[investigation.GapCode]string{
	investigation.GapCauseUnverified:     "The cause is not verified by the collected evidence.",
	investigation.GapConfigUnknown:       "OpsCart did not read the related configuration, so it remains unverified.",
	investigation.GapLogPartial:          "Part of the log was not examined: the read was bounded or held lines that could not be classified safely.",
	investigation.GapUnsupported:         "Some collected evidence is not interpreted by OpsCart's local rules.",
	investigation.GapBeforeCandidate:     "A probe failure predates the latest run, so it is historical.",
	investigation.GapLogsDisabled:        "Application log reads are disabled in this deployment.",
	investigation.GapLogDenied:           "Access to the container log was denied.",
	investigation.GapLogTimeout:          "The container log read timed out.",
	investigation.GapLogUnavailable:      "Kubernetes retains no log for the selected run.",
	investigation.GapEventsUnknown:       "Kubernetes events could not be read.",
	investigation.GapStale:               "Cluster data may be stale.",
	investigation.GapPreviousRun:         "Some evidence concerns an earlier run of the container.",
	investigation.GapOtherContainer:      "Some evidence concerns a different container.",
	investigation.GapBounded:             "Lower-priority findings were omitted.",
	investigation.GapTerminationUnknown:  "Kubernetes did not report how the run ended.",
	investigation.GapUsageUnknown:        "Actual resource usage is not measured.",
	investigation.GapSchedulerReason:     "The scheduler did not report a reason.",
	investigation.GapRecovered:           "The container now reports Ready, so the condition may have recovered.",
	investigation.GapRunUnconfirmed:      "The evidence could not be confirmed to belong to the reported run.",
	investigation.GapUnknownRun:          "The container run is not identified.",
	investigation.GapReplacedPod:         "The pod was replaced.",
	investigation.GapAccessDenied:        "A Kubernetes read was refused.",
	investigation.GapReadTimeout:         "A Kubernetes read timed out.",
	investigation.GapReadFailed:          "A Kubernetes read failed.",
	investigation.GapExpired:             "Some evidence has expired.",
	investigation.GapConflict:            "Some collected evidence conflicts.",
	investigation.GapHistoryMissing:      "Incident history is not available.",
	investigation.GapRestartEventMissing: "No Killing event is retained for the latest run: Kubernetes limits how often it updates repeated events and lets them expire.",
	investigation.GapEnvironmentSource:   "OpsCart does not read what other objects add to the container's environment.",
	investigation.GapMultipleFailures:    "The application reported more than one failure, and the log does not show whether one caused another.",
}

// logGaps restate a log notice the panel already shows.
var logGaps = []investigation.GapCode{investigation.GapUnsupported, investigation.GapLogDenied,
	investigation.GapLogTimeout, investigation.GapLogUnavailable, investigation.GapRunUnconfirmed}

// limitTexts lists each limitation once, in the engine's order.
func limitTexts(limits []diagLimit, logNotice bool) []string {
	var out []string
	for _, l := range limits {
		code := investigation.GapCode(l.Code)
		if logNotice && slices.Contains(logGaps, code) {
			continue
		}
		text, ok := gapTexts[code]
		if !ok {
			text = "Some evidence could not be verified."
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	return out
}

func containerNoun(name string, init bool) string {
	switch {
	case name == "":
		return "the container"
	case init:
		return "init container " + name
	}
	return "container " + name
}

func runWord(r investigation.Recency) string {
	if name := runName(r); name != "" {
		return name + " run"
	}
	return "same run"
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
