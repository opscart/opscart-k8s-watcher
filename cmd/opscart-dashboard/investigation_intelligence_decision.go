package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Compact wording of the engine's decision for OpsCart Intelligence: a
// short explanation of an application-reported primary finding, the
// Kubernetes impact as a few labels, and the caveat the summary must keep.
// Each is built from codes and the structured values of cited
// observations; none reads an engine sentence or log text, and none relates
// findings beyond what the engine's relations say.

// brief explains an application-reported finding in one or two sentences
// without naming the container, which the page header already shows. Other
// findings keep the engine's statement.
func (ix intelIndex) brief(f investigation.Finding) string {
	switch f.Code {
	case investigation.FindingApplicationFailure:
		if o, ok := ix.cited(f, investigation.CodeApplicationFailure); ok && f.Certainty == "" {
			return failureBrief(o.Detail)
		}
	case investigation.FindingTokenRejected, investigation.FindingTokenExpiryReported:
		if o, ok := ix.cited(f, investigation.CodeRequestFailed); ok {
			return tokenBrief(o)
		}
	case investigation.FindingRouteRejected:
		if o, ok := ix.cited(f, investigation.CodeRequestFailed); ok && o.Detail.Method != "" && o.Detail.Path != "" {
			d := o.Detail
			s := fmt.Sprintf("The application's outbound %s %s request", d.Method, d.Path)
			if d.Operation != "" {
				s += " for " + d.Operation
			}
			if d.Dependency != "" {
				s += " to " + d.Dependency
			}
			return s + fmt.Sprintf(" returned HTTP %d. The intended route is not established.", o.Status)
		}
	}
	return f.Summary
}

// conditionWords state a reported condition about a named thing, and as a
// clause when nothing is named.
var conditionWords = map[investigation.Condition][2]string{
	investigation.ConditionNotFound:        {"could not be found", "something it requires could not be found"},
	investigation.ConditionMissing:         {"is missing", "something it requires is missing"},
	investigation.ConditionUnavailable:     {"is unavailable", "something it requires is unavailable"},
	investigation.ConditionTimedOut:        {"timed out", "an operation timed out"},
	investigation.ConditionRefused:         {"refused the connection", "a connection was refused"},
	investigation.ConditionDenied:          {"denied access", "access was denied"},
	investigation.ConditionUnauthenticated: {"rejected authentication", "authentication failed"},
	investigation.ConditionInvalid:         {"is invalid", "a value or setting is invalid"},
	investigation.ConditionExists:          {"already exists", "something it creates already exists"},
	investigation.ConditionExpired:         {"has expired", "something it uses has expired"},
	investigation.ConditionExhausted:       {"is exhausted", "a resource or limit is exhausted"},
}

// failureBrief says what the application reported failing, then the one
// qualification that matters most.
func failureBrief(d investigation.Detail) string {
	f := d.Failure
	during := ""
	if verb, object, _ := strings.Cut(d.Operation, "_"); verb != "" {
		during = " while " + strings.TrimSpace(gerundOf(verb)+" "+strings.ReplaceAll(object, "_", " "))
	}
	subject, named := strings.ReplaceAll(f.Subject, "_", " "), d.Host+f.Entity
	var s string
	switch words, ok := conditionWords[f.Condition]; {
	case f.Condition == investigation.ConditionNullValue:
		none := "null"
		if f.Format == investigation.FormatPython {
			none = "None"
		}
		s = "The application used a " + none + " value where a value was required" + during + "."
	case f.Condition == investigation.ConditionExpired && subject != "" && d.Host != "":
		s = "The application reported that the " + subject + " it uses for " + d.Host + " " + words[0] + during + "."
	case ok && named != "":
		s = "The application reported that the " + orText(subject, "resource") + " " + named + " " + words[0] + during + "."
	case ok && subject != "":
		s = "The application reported that the " + subject + " " + words[0] + during + "."
	case ok:
		s = "The application reported that " + words[1] + during + "."
	default:
		s = "The application reported " + failureKindNoun(f) + during
		if name := simpleTypeName(d.Exception); name != "" {
			s += " (" + name + ")"
		}
		s += "."
	}
	switch {
	case f.Repeated:
		s += " It was reported " + groupDigits(d.Count) + " times in the lines read, and no later line reports it working."
	case f.Disposition == investigation.DispositionSimulated:
		s += " The report marks it as simulated, not as an observed failure."
	case f.Partial:
		s += " Part of the report was cut off, so a deeper cause may not be shown."
	case d.Reason != "":
		s += " Error code " + d.Reason + "."
	case f.Phase == investigation.PhaseStartup:
		s += " It was reported during startup."
	case f.Uncaught:
		s += " The runtime reported it as unhandled."
	}
	return s
}

func failureKindNoun(f investigation.FailureDetail) string {
	switch {
	case f.Phase == investigation.PhaseStartup:
		return "a startup failure"
	case f.Kind == investigation.KindPanic:
		return "a runtime panic"
	case f.Kind == investigation.KindFatal:
		return "a fatal runtime error"
	case f.Uncaught:
		return "an unhandled exception"
	case f.Repeated, f.Unmarked:
		return "a failure"
	}
	return "an error"
}

func tokenBrief(o investigation.Observation) string {
	d := o.Detail
	s := "The application's " + orText(d.Operation, "token") + " request"
	if d.Dependency != "" {
		s += " to " + d.Dependency
	}
	s += fmt.Sprintf(" was rejected with HTTP %d", o.Status)
	switch d.Expiry {
	case investigation.ExpiryReported:
		return s + ", and the application reports that the client secret expired."
	case investigation.ExpirySimulated:
		return s + "; the rejection reason is unknown. The reported expiry is simulated by a fault drill, not an observed expiry."
	}
	return s + "; the rejection reason is unknown."
}

// impact labels the Kubernetes findings that show the primary finding's
// effect, then the container's restart count when Kubernetes reports one.
func (ix intelIndex) impact(primary investigation.Finding, ids []string) []string {
	var out []string
	add := func(label string) {
		if label != "" && !slices.Contains(out, label) {
			out = append(out, label)
		}
	}
	cited := []investigation.Finding{primary}
	for _, id := range ids {
		if f, ok := ix.byID[id]; ok {
			add(ix.impactLabel(f))
			cited = append(cited, f)
		}
	}
	restarts := 0
	for _, f := range cited {
		ids := slices.Clone(f.Support)
		for _, g := range f.Limits {
			if g.Code == investigation.GapPreviousRun {
				ids = append(ids, g.Support...) // the state of the run that followed
			}
		}
		for _, id := range ids {
			if o := ix.obs[id]; o.Source == investigation.SourcePodStatus && o.Target.Run.RestartsKnown {
				restarts = max(restarts, o.Target.Run.Restarts)
			}
		}
	}
	switch {
	case restarts == 1:
		add("1 restart")
	case restarts > 1:
		add(groupDigits(restarts) + " restarts")
	}
	if len(out) == 0 {
		if _, ok := ix.cited(primary, investigation.CodeRunningUnready); ok {
			add("Running but not ready")
		}
	}
	return out
}

func (ix intelIndex) impactLabel(f investigation.Finding) string {
	probe := func(code investigation.Code) string {
		word := capitalize(probeKindWord(code))
		if o, ok := ix.cited(f, code); ok {
			switch {
			case o.Status > 0:
				return fmt.Sprintf("%s HTTP %d", word, o.Status)
			case o.Detail.Reason == investigation.ProbeTimeout:
				return word + " timed out"
			case o.Detail.Reason == investigation.ProbeRefused:
				return word + " refused"
			}
		}
		return word + " failing"
	}
	exit := func() string {
		if o, ok := ix.cited(f, investigation.CodeContainerTerminated); ok {
			switch {
			case o.Detail.Signal > 0:
				return fmt.Sprintf("Signal %d", o.Detail.Signal)
			case o.Detail.ExitCodeKnown:
				return fmt.Sprintf("Exit code %d", o.Detail.ExitCode)
			}
		}
		return "Exited"
	}
	switch f.Code {
	case investigation.FindingReadinessFailing:
		return probe(investigation.CodeProbeFailed)
	case investigation.FindingLivenessFailing:
		return probe(investigation.CodeLivenessFailed)
	case investigation.FindingStartupFailing:
		return probe(investigation.CodeStartupFailed)
	case investigation.FindingProbeRestart:
		if o, ok := ix.cited(f, investigation.CodeProbeRestart); ok && o.Detail.Probe.Kind != "" {
			return "Restarted by the kubelet after the " + o.Detail.Probe.Kind + " probe failed"
		}
		return "Restarted by the kubelet after a probe failed"
	case investigation.FindingExitNonZero, investigation.FindingSignalTermination, investigation.FindingExitsSuccessfully:
		return exit()
	case investigation.FindingSigkill:
		return exit() + " without OOMKilled"
	case investigation.FindingRestartBackoff:
		return "CrashLoopBackOff"
	case investigation.FindingTerminatedUnknown:
		return "Ended for an unreported reason"
	case investigation.FindingWaitingOnInit:
		return "Application containers not started"
	case investigation.FindingUnschedulable:
		return "Pod not scheduled"
	case investigation.FindingNodeMemoryPressure:
		return "Node under memory pressure"
	}
	return ix.title(f)
}

// caveat keeps visible that an application-reported primary finding is not
// shown to cause its Kubernetes impact, unless a relation establishes it or
// the finding is confirmed, and that a selected past run's failure is not
// shown to continue.
func (ix intelIndex) caveat(primary investigation.Finding, impact []string, relations []diagRelation) string {
	notes := []string{ix.certaintyNote(primary), ix.pastRunNote(primary), ix.causeNote(primary, impact, relations)}
	return strings.Join(slices.DeleteFunc(notes, func(s string) bool { return s == "" }), " ")
}

// pastRunNote sets a failure of a selected past run apart from the run that
// followed it, whose state the finding's limit cites.
func (ix intelIndex) pastRunNote(primary investigation.Finding) string {
	for _, g := range primary.Limits {
		if g.Code != investigation.GapPreviousRun || !ix.fromLogs(primary) {
			continue
		}
		for _, id := range g.Support {
			state := ""
			switch ix.obs[id].Code {
			case investigation.CodeRunningReady:
				state = "running and ready"
			case investigation.CodeRunningUnready:
				state = "running but not ready"
			default:
				continue
			}
			return "Reported by the previous run. The container has since restarted and is " + state + "; this log does not show whether the failure continues."
		}
	}
	return ""
}

func (ix intelIndex) causeNote(primary investigation.Finding, impact []string, relations []diagRelation) string {
	if !ix.fromLogs(primary) || len(impact) == 0 || primary.Certainty == investigation.CertaintyConfirmed {
		return ""
	}
	if slices.ContainsFunc(relations, func(r diagRelation) bool {
		return r.Application == primary.ID && r.Kind == string(investigation.RelationEstablished)
	}) {
		return ""
	}
	var nouns []string
	add := func(n string) {
		if !slices.Contains(nouns, n) {
			nouns = append(nouns, n)
		}
	}
	for _, id := range impact {
		switch ix.byID[id].Code {
		case investigation.FindingReadinessFailing:
			add("the readiness failure")
		case investigation.FindingLivenessFailing:
			add("the liveness probe failure")
		case investigation.FindingStartupFailing:
			add("the startup probe failure")
		case investigation.FindingExitNonZero, investigation.FindingSignalTermination, investigation.FindingSigkill,
			investigation.FindingRestartBackoff, investigation.FindingProbeRestart, investigation.FindingTerminatedUnknown:
			add("the restarts")
		}
	}
	if len(nouns) == 0 {
		return ""
	}
	return "Not established: whether this failure caused " + strings.Join(nouns, " or ") + "."
}

// groupDigits writes 4712 as "4,712", as the engine's summaries do.
func groupDigits(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func gerundOf(verb string) string {
	if strings.HasSuffix(verb, "e") && !strings.HasSuffix(verb, "ee") {
		return verb[:len(verb)-1] + "ing"
	}
	return verb + "ing"
}

func orText(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}

// withoutLocation drops the closing "Reported as X at F line N." of a check
// when the headline above it already ends in the same "X at F:N".
func withoutLocation(check, headline string) string {
	const lead = " Reported as "
	i := strings.LastIndex(check, lead)
	if i < 0 || !strings.HasSuffix(check, ".") {
		return check
	}
	where := strings.Replace(check[i+len(lead):len(check)-1], " line ", ":", 1)
	if where == "" || !strings.HasSuffix(headline, where) {
		return check
	}
	return check[:i]
}
