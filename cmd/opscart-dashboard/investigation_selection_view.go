package main

import (
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// How the analysis of a run's log chose among the failures it reports, as the
// response and the panel show it. Everything here is a code, a count or the ID
// of an observation the response already lists: no log text, no value the
// failures were matched by and no hash of one.

// diagSelection is the selection made for the log read.
type diagSelection struct {
	Result   string   `json:"result"` // selected, ambiguous, insufficient or quiet
	Reason   string   `json:"reason,omitempty"`
	Selected string   `json:"selected,omitempty"` // evidence ID; set only when one failure leads
	Cited    []string `json:"cited,omitempty"`    // evidence IDs, the selected one first
	Eligible int      `json:"eligible"`
	Earlier  int      `json:"earlier,omitempty"` // stood before records that were not read
	// Failures that did not compete, by why.
	Recovered int `json:"recovered,omitempty"`
	Handled   int `json:"handled,omitempty"`
	Simulated int `json:"simulated,omitempty"`
	Cleanup   int `json:"while_stopping,omitempty"`
	Unproven  int `json:"not_shown_to_stand,omitempty"`

	Limits []string `json:"limitations,omitempty"`
}

// diagFailure is one presented failure of the log. Its states are apart from
// each other: none follows from the selection.
type diagFailure struct {
	Evidence    string `json:"evidence"`
	Role        string `json:"role"` // selected, cited or other
	Phase       string `json:"phase"`
	Recovery    string `json:"recovery"`
	Disposition string `json:"disposition,omitempty"`
	Certainty   string `json:"certainty,omitempty"` // of the finding it leads
	Count       int    `json:"count"`
}

// diagOmissions counts what the analysis recognized and does not present, and
// what it could not read. Unless Exact, each count is the least it can be.
type diagOmissions struct {
	Failures   int  `json:"failures,omitempty"`
	Warnings   int  `json:"repeated_warnings,omitempty"`
	Reports    int  `json:"reports,omitempty"` // of failures no longer told apart
	Requests   int  `json:"failed_requests,omitempty"`
	Successes  int  `json:"successes,omitempty"`
	Unreadable int  `json:"unreadable_records,omitempty"`
	Unexamined int  `json:"unexamined_records,omitempty"`
	Earlier    int  `json:"before_unread_records,omitempty"`
	Bounded    int  `json:"over_evidence_bound,omitempty"`
	Exact      bool `json:"exact"`
}

// Limitations of a selection.
const (
	limitUnreadInterval  = "unread_interval"        // records between the ones read were not examined
	limitEndUnread       = "later_records_unread"   // nothing shows what followed the leading failure
	limitUnreadable      = "unreadable_records"     // some records could not be classified
	limitRecoveryUnknown = "recovery_unknown"       // of a cited failure
	limitCountsPartial   = "omissions_not_exact"    // the omission counts are the least they can be
	limitNothingSeparate = "no_supported_separator" // several stood and nothing shows which leads
)

func newDiagSelection(d combinedDiagnosis) (*diagSelection, []diagFailure, *diagOmissions) {
	if len(d.Case.Selections) == 0 {
		return nil, nil, nil
	}
	s := d.Case.Selections[len(d.Case.Selections)-1]
	out := &diagSelection{Result: string(s.Result), Reason: string(s.Reason), Cited: slices.Clone(s.Cited), Eligible: s.Eligible, Earlier: s.Earlier,
		Recovered: s.Recovered, Handled: s.Handled, Simulated: s.Simulated, Cleanup: s.Cleanup, Unproven: s.Unproven}
	if s.Result == investigation.SelectionSelected {
		out.Selected = s.Cited[0]
	}
	var failures []diagFailure
	unknown := false
	for _, o := range d.Case.Evidence {
		if o.Code != investigation.CodeApplicationFailure || !slices.Contains(o.Support, s.Read) {
			continue
		}
		f := o.Detail.Failure
		v := diagFailure{Evidence: o.ID, Role: "other", Phase: orText(string(f.Phase), "unknown"),
			Recovery: orText(string(f.Recovery), string(investigation.RecoveryUnknown)), Disposition: string(f.Disposition), Count: max(o.Detail.Count, 1)}
		switch {
		case o.ID == out.Selected:
			v.Role = "selected"
		case slices.Contains(s.Cited, o.ID):
			v.Role = "cited"
		}
		unknown = unknown || v.Role != "other" && v.Recovery == string(investigation.RecoveryUnknown)
		for _, r := range d.Local.Result.Findings {
			if len(r.Support) > 0 && r.Support[0] == o.ID && r.Certainty != "" {
				v.Certainty = string(r.Certainty)
			}
		}
		failures = append(failures, v)
	}
	omitted := newDiagOmissions(d.Omissions)
	for _, l := range []struct {
		code string
		when bool
	}{
		{limitNothingSeparate, s.Result == investigation.SelectionAmbiguous},
		{limitUnreadInterval, d.Coverage != nil && (d.Coverage.Gap == gapUnexamined || d.Coverage.Gap == gapUncertain)},
		{limitEndUnread, len(s.Cited) > 0 && slices.ContainsFunc(d.Reads, func(r investigation.LogRead) bool { return r.ID == s.Read && r.EndUnseen })},
		{limitRecoveryUnknown, unknown},
		{limitUnreadable, omitted.Unreadable > 0},
		{limitCountsPartial, !omitted.Exact},
	} {
		if l.when {
			out.Limits = append(out.Limits, l.code)
		}
	}
	return out, failures, omitted
}

func newDiagOmissions(o logsignal.Omissions) *diagOmissions {
	return &diagOmissions{Failures: o.Failures, Warnings: o.Warnings, Reports: o.Reports, Requests: o.Requests + o.RequestRecords,
		Successes: o.Successes, Unreadable: o.Unread, Unexamined: o.Unexamined, Earlier: o.Earlier, Bounded: o.Combined, Exact: o.Exact}
}

// leadTexts say what set the leading failure apart from the others that stood.
var leadTexts = map[investigation.SelectionReason]string{
	investigation.ReasonSpecific:     "It leads because the other reports do not say what failed.",
	investigation.ReasonExplained:    "It leads because the others do not say why they failed.",
	investigation.ReasonTerminal:     "It leads because its record reports it as fatal or unhandled, or says that the application did not start.",
	investigation.ReasonLastOutput:   "It leads because it is the last output of a run that failed, and no error record explains the failure.",
	investigation.ReasonStanding:     "It leads because a later success may concern each of the others.",
	investigation.ReasonCorroborated: "It leads because the container's specification agrees with it.",
	investigation.ReasonBlockedWork:  "It leads because its report shows work waiting, which no other report does.",
	investigation.ReasonPersistent:   "It leads because it was still being reported after every other failure. How often it was reported did not decide this.",
}

// selectionNotes say how the leading failure was chosen, what did not compete
// and what the analysis leaves out, for the panel.
func selectionNotes(v *localDiagnosisView) []string {
	s := v.Logs.Selection
	if s == nil {
		return nil
	}
	var out []string
	if s.Eligible > 1 && s.Result == string(investigation.SelectionSelected) {
		if text := leadTexts[investigation.SelectionReason(s.Reason)]; text != "" {
			out = append(out, countNoun(s.Eligible, "failure", "failures")+" stood in this log. "+text)
		}
	}
	out = append(out, asideNotes(*s)...)
	if o := v.Logs.Omissions; o != nil && o.Failures+o.Warnings+o.Reports > 0 {
		least := ""
		if !o.Exact {
			least = "at least "
		}
		note := "Recognized and not shown: " + least + countNoun(o.Failures+o.Warnings, "further failure", "further failures") + "."
		if o.Reports > 0 {
			// Their failures were dropped to bound memory, before the selection.
			note += " " + countNoun(o.Reports, "report", "reports") + " beyond the evidence bound could not be compared with the others."
		} else {
			note += " All of them were considered."
		}
		out = append(out, note)
	}
	return out
}

// asideNotes say why failures that the log reports did not compete.
func asideNotes(s diagSelection) []string {
	var out []string
	add := func(n int, one, many string) {
		switch {
		case n == 1:
			out = append(out, "1 reported failure "+one)
		case n > 1:
			out = append(out, groupDigits(n)+" reported failures "+many)
		}
	}
	add(s.Recovered, "was followed by a success of the same operation, so it is not shown as active.", "were followed by a success of the same operation, so they are not shown as active.")
	add(s.Simulated, "is marked as simulated by the application.", "are marked as simulated by the application.")
	add(s.Cleanup, "was logged while the application was stopping.", "were logged while the application was stopping.")
	add(s.Handled, "is reported as expected or handled.", "are reported as expected or handled.")
	add(s.Unproven, "is not shown to stand: no evidence shows whether it lasted or matters now.", "are not shown to stand: no evidence shows whether they lasted or matter now.")
	return out
}
