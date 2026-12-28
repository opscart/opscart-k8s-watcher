package investigation

import (
	"slices"
	"strings"
)

// Decision is the prioritized reading of a Local result: what to look at,
// what to do and how to confirm recovery. Finding is Findings[0]. Action
// and Verify index Result.Recommendations, or are -1 when none applies.
// Action addresses the primary finding: a remediation the evidence
// establishes, else the next check dedicated to it. Impact lists the
// Kubernetes findings of the primary finding's pod and container that
// describe how the failure shows, in result order; listing them relates
// nothing causally.
type Decision struct {
	Finding string
	Action  int
	Impact  []string
	Verify  int
}

// ActionConfirmRecovered verifies that an application-reported primary
// failure is gone and its Kubernetes impact with it.
const ActionConfirmRecovered ActionCode = "confirm_failure_recovered"

// impacts are the draft Kubernetes findings that show how primary p
// affects its pod and container, in priority order: current, not
// application-sourced, not the primary, not a relationship and not the state
// of a run that followed the selected one.
func (l *localDiagnosis) impacts(order []int, p int) []int {
	primary, r := l.findings[p], l.priority()
	var out []int
	for _, i := range order {
		f := l.findings[i]
		switch {
		case i == p, f.tier == tierHistorical, f.Code == FindingSameRun, r.log(f.Finding) != nil,
			f.Target.PodUID != primary.Target.PodUID && f.Target.PodUID != "",
			l.aboutOtherRun(f.Finding, primary.Finding):
			continue
		case f.Target.Container != "" && primary.Target.Container != "" && f.Target.Container != primary.Target.Container:
			continue
		}
		out = append(out, i)
	}
	return out
}

// verifyRecovery adds, for an application-reported primary failure, the
// recovery check that names both the failed operation and the Kubernetes
// impact: "Confirm EntityClient initializes successfully, the startup probe
// passes and the container keeps running without new restarts." It
// asserts no cause.
func (l *localDiagnosis) verifyRecovery(p int, impact []int) {
	f := l.findings[p]
	o := l.priority().log(f.Finding)
	if o == nil || l.priority().specificity(f.Finding) != specApplication {
		return
	}
	clauses := []string{recoveredClause(*o)}
	if f.Code == FindingFailuresUnseparated {
		clauses[0] = "none of the reported failures recurs"
	}
	restarts := false
	for _, i := range impact {
		k := l.findings[i]
		switch k.Code {
		case FindingStartupFailing:
			clauses = append(clauses, "the startup probe passes")
		case FindingLivenessFailing:
			clauses = append(clauses, "the liveness probe passes")
		case FindingReadinessFailing:
			clauses = append(clauses, "the container becomes Ready")
		case FindingExitNonZero, FindingSignalTermination, FindingSigkill, FindingTerminatedUnknown,
			FindingRestartBackoff, FindingProbeRestart:
			restarts = true
		}
	}
	if restarts {
		clause := "the container keeps running without new restarts"
		if l.priority().inits[containerKey(f.Target)] {
			clause = "the init container exits 0 so the application containers can start"
		}
		clauses = append(clauses, clause)
	}
	clauses = slices.Compact(clauses)
	text := clauses[0]
	if n := len(clauses); n > 1 {
		text = strings.Join(clauses[:n-1], ", ") + " and " + clauses[n-1]
	}
	cited := append([]int{p}, impact...)
	l.act(Recommendation{Kind: ActionVerification, Code: ActionConfirmRecovered, Target: f.Target,
		Summary: "Confirm " + text + "."}, cited...)
}

// recoveredClause states that the reported failure no longer occurs, from
// its structured values only.
func recoveredClause(o Observation) string {
	d := o.Detail
	if o.Code == CodeRequestFailed {
		request, _ := requestPhrase(o)
		if d.Method != "" && d.Path != "" {
			request = d.Method + " " + d.Path + " request"
			if d.Dependency != "" {
				request += " to " + d.Dependency
			}
		}
		return "the " + request + " succeeds"
	}
	verb, object := operationWords(d.Operation)
	if first, _, _ := strings.Cut(object, "_"); slices.Contains([]string{"against", "to", "from", "in", "on", "at", "with", "for"}, first) {
		verb, object = "", "" // the words after a verb that takes no object
	}
	switch f := d.Failure; {
	case sharedLibrary(f.Named):
		return "a new run loads " + f.Named
	case f.Condition == ConditionExpired && f.Subject == "certificate" && d.Host != "":
		return "the application verifies the certificate of " + d.Host
	case verb != "" && object != "":
		return words(object) + " " + thirdPerson(verb) + " successfully"
	case statementDecides(o):
		return recoveredStatement(f.Statement)
	case verb == "connect" && d.Host != "":
		return "the application connects to " + d.Host
	case d.Exception != "" && d.File != "" && d.Line > 0:
		return "a new run no longer reports " + simpleType(d.Exception) + " at " + d.File + " line " + itoa(d.Line)
	case d.Exception != "":
		return "a new run no longer reports " + simpleType(d.Exception)
	case verb != "":
		return "the application can " + verb + " again"
	}
	return "a new run no longer reports the failure"
}

// thirdPerson conjugates an operation verb: initialize, initializes;
// connect, connects; flush, flushes.
func thirdPerson(verb string) string {
	switch {
	case strings.HasSuffix(verb, "s"), strings.HasSuffix(verb, "sh"), strings.HasSuffix(verb, "ch"),
		strings.HasSuffix(verb, "x"), strings.HasSuffix(verb, "z"):
		return verb + "es"
	case len(verb) > 1 && strings.HasSuffix(verb, "y") && !strings.ContainsRune("aeiou", rune(verb[len(verb)-2])):
		return verb[:len(verb)-1] + "ies"
	}
	return verb + "s"
}

// decide reads the Decision from an assembled result. ids maps the draft
// findings that were kept to their IDs.
func (l *localDiagnosis) decide(r Result, ids map[int]string, impact []int) Decision {
	d := Decision{Action: -1, Verify: -1}
	if len(r.Findings) == 0 {
		return d
	}
	d.Finding = r.Findings[0].ID
	for _, i := range impact {
		if id, ok := ids[i]; ok {
			d.Impact = append(d.Impact, id)
		}
	}
	cites := func(a Recommendation, id string) bool { return slices.Contains(a.Findings, id) }
	best := func(match func(Recommendation) bool, prefer func(a, b Recommendation) bool) int {
		pick := -1
		for i, a := range r.Recommendations {
			if match(a) && (pick < 0 || prefer(a, r.Recommendations[pick])) {
				pick = i
			}
		}
		return pick
	}
	// A remediation the evidence establishes, else the check that is most
	// dedicated to the primary finding; result order breaks ties.
	d.Action = best(func(a Recommendation) bool { return a.Kind != ActionVerification && cites(a, d.Finding) },
		func(a, b Recommendation) bool {
			if (a.Kind == ActionRemediation) != (b.Kind == ActionRemediation) {
				return a.Kind == ActionRemediation
			}
			return len(a.Findings) < len(b.Findings)
		})
	if d.Action < 0 {
		d.Action = best(func(a Recommendation) bool { return a.Kind == ActionNextCheck }, func(a, b Recommendation) bool { return false })
	}
	// The composed recovery check, else the primary finding's own, else one
	// for its impact.
	d.Verify = best(func(a Recommendation) bool { return a.Kind == ActionVerification && cites(a, d.Finding) },
		func(a, b Recommendation) bool {
			return a.Code == ActionConfirmRecovered && b.Code != ActionConfirmRecovered
		})
	for _, id := range d.Impact {
		if d.Verify < 0 {
			d.Verify = best(func(a Recommendation) bool { return a.Kind == ActionVerification && cites(a, id) },
				func(a, b Recommendation) bool { return false })
		}
	}
	return d
}
