package investigation

import (
	"slices"
	"strings"
)

// Wording for a log that supports no single failure: several stand and none
// is shown to lead, or the log contradicts itself about one. Like every
// summary, it holds structured values only.

// recoverySentence says what the lines read show of a failure after its last
// report. A repeated failure already says that nothing reports it working.
func recoverySentence(f FailureDetail) string {
	switch {
	case f.Repeated, f.Terminal, f.Uncaught, f.Unlabelled: // it says so already, or ended what it concerns
		return ""
	case f.Recovery == RecoveryUnresolved:
		return "The log read after it reports no recovery."
	case f.Recovery == RecoveryUnknown:
		return "Whether it has recovered is not known from the lines read."
	}
	return ""
}

// namedFailure names one of several failures by what failed and against what.
func namedFailure(o Observation) string {
	d, f := o.Detail, o.Detail.Failure
	s := failureNames([]Observation{o})
	if d.Host != "" {
		s += " (" + d.Host + ")"
	}
	if d.Count > 1 {
		s += ", " + countText(d.Count) + " times"
	}
	if f.Warning {
		s += ", as a warning"
	}
	return s
}

func listed(obs []Observation, name func(Observation) string) string {
	names := make([]string, len(obs))
	for i, o := range obs {
		names[i] = name(o)
	}
	return strings.Join(names, "; ")
}

func unseparatedSummary(s FailureSelection, cited []Observation) string {
	head := failureSubject(cited[0].Target) + " reported " + plural(s.Eligible, "failure", "failures") +
		" that stood, and nothing in the evidence shows which matters most"
	text := head + ": " + listed(cited, namedFailure) + "."
	if more := s.Eligible - len(cited); more > 0 {
		text += " " + plural(more, "further failure is", "further failures are") + " not listed here."
	}
	if slices.ContainsFunc(cited, func(o Observation) bool {
		return o.Detail.Failure.Recovery == RecoveryUnknown && !o.Detail.Failure.Open
	}) {
		text += " A later success may concern one of them; the log does not say which."
	}
	if len(text) > maxSummaryLength {
		text = head + "."
	}
	return text
}

func unseparatedCheck(cited []Observation) string {
	text := "Find out which of these the failing work depends on: " + listed(cited, func(o Observation) string { return failureNames([]Observation{o}) }) +
		". The work that waits for one of them, or a record that names one as the reason it stopped, would settle which to investigate first."
	if len(text) > maxSummaryLength {
		text = "Find out which of the reported failures the failing work depends on; a record that names one as the reason it stopped would settle which to investigate first."
	}
	return text
}

func conflictSummary(cited []Observation) string {
	o := cited[0]
	text := failureSubject(o.Target) + " reported " + namedFailure(o) + reportedAt(o) +
		", and a later record reports the same request accepted. The log does not show which outcome stands, so no failure is concluded."
	if len(text) > maxSummaryLength {
		text = failureSubject(o.Target) + " reported both a failure and a later success of one request, so no failure is concluded."
	}
	return text
}

func conflictCheck(o Observation) string {
	peer := o.Detail.Host
	if peer == "" {
		peer = "the system that received it"
	}
	return "Look up the final outcome of that request in " + peer + " before treating it as failed: the application reported it both failing and accepted."
}

func reportedAt(o Observation) string {
	if o.EvidenceAt.IsZero() {
		return ""
	}
	return " at " + o.EvidenceAt.UTC().Format("15:04:05") + " UTC"
}
