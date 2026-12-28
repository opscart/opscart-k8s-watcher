package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The application's own explanation of a failure, as the local analysis
// response and the panel show it: quoted, attributed to the application and
// apart from what OpsCart concludes. It lives in the request that read the
// log and in its response only; nothing here stores, logs or shares it.

// diagReported is a reported reason in the local analysis response.
type diagReported struct {
	State       string `json:"state"` // stated, absent or withheld
	Text        string `json:"text,omitempty"`
	Context     string `json:"context,omitempty"`
	Interpreted bool   `json:"interpreted"` // OpsCart recognizes the condition it states, or confirmed what it reports
	Truncated   bool   `json:"truncated,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
}

// reportedReason is the reason of the application failure f restates.
func reportedReason(r investigation.Result, f investigation.Finding) *diagReported {
	o, ok := newIntelIndex(r).cited(f, investigation.CodeApplicationFailure)
	if !ok || !reportsOne(f) || o.Detail.Failure.Reported.State == investigation.ReasonUnknown {
		return nil
	}
	x := o.Detail.Failure.Reported
	return &diagReported{State: string(x.State), Text: x.Text, Context: x.Context, Truncated: x.Truncated, Redacted: x.Redacted,
		Interpreted: interpreted(o.Detail, f.Certainty)}
}

// reportsOne tells a finding that restates one failure from one that several
// share; those each keep their own reason.
func reportsOne(f investigation.Finding) bool {
	return f.Code == investigation.FindingApplicationFailure || f.Code == investigation.FindingFailureConflicting
}

// interpreted reports that OpsCart says more about a failure than its report:
// it knows the condition, or it confirmed the finding that rests on it.
func interpreted(d investigation.Detail, c investigation.Certainty) bool {
	return d.Failure.Condition != investigation.ConditionNone || c == investigation.CertaintyConfirmed
}

// intelReported is a reported reason in the panel. Text and Context are the
// application's words; Note is OpsCart's, and says what the operator is not
// seeing or that OpsCart does not understand the reason.
type intelReported struct {
	State, Text, Context, Note string
	Kubernetes                 bool // Kubernetes' message, not the application's
}

func newIntelReported(d investigation.Detail, c investigation.Certainty) *intelReported {
	x := d.Failure.Reported
	r := &intelReported{State: string(x.State), Text: x.Text, Context: x.Context}
	var notes []string
	switch x.State {
	case investigation.ReasonStated:
		if d.Failure.Unmarked {
			notes = append(notes, "The application did not mark this line as an error.")
		}
		if d.Failure.Condition == investigation.ConditionNone {
			if d.Failure.Unlabelled {
				notes = append(notes, "This is the last output of the failed run, not a record marked as an error.")
			}
			if !interpreted(d, c) {
				notes = append(notes, "OpsCart shows this reason as reported; it does not interpret this kind of failure.")
			}
		}
		if x.Truncated {
			notes = append(notes, "Shortened.")
		}
		if x.Redacted {
			notes = append(notes, "Sensitive or bulky parts were removed.")
		}
	case investigation.ReasonAbsent:
		notes = append(notes, "The application reported no reason for this failure in the analyzed log.")
	case investigation.ReasonWithheld:
		notes = append(notes, "The application reported a reason, but OpsCart withheld it because it could not be shown safely.")
	default:
		return nil
	}
	r.Note = strings.Join(notes, " ")
	return r
}

// newIntelOutput presents a run's last output, for a run whose log explains
// nothing OpsCart recognizes. It is the operator's to read: its label says
// that it is not interpreted, and nothing calls it a failure or a cause.
func newIntelOutput(l diagLogStatus) *intelReported {
	if l.Output == nil {
		return nil
	}
	x := l.Output
	r := &intelReported{State: x.State, Text: x.Text}
	if x.State == string(investigation.ReasonWithheld) {
		r.Note = "Withheld: it could not be shown safely. Read this run's log with authorized access."
		return r
	}
	if x.Truncated {
		r.Note = "Shortened."
	}
	if x.Redacted {
		r.Note = strings.TrimSpace(r.Note + " Sensitive or bulky parts were removed.")
	}
	return r
}

func (ix intelIndex) reported(f investigation.Finding) *intelReported {
	if f.Code == investigation.FindingFailuresUnseparated {
		return nil
	}
	if !reportsOne(f) {
		return ix.kubernetesMessage(f)
	}
	o, ok := ix.cited(f, investigation.CodeApplicationFailure)
	if !ok {
		return nil
	}
	return newIntelReported(o.Detail, f.Certainty)
}

// kubernetesMessage is what Kubernetes says about the condition f reports,
// from the first cited observation that holds its message.
func (ix intelIndex) kubernetesMessage(f investigation.Finding) *intelReported {
	for _, id := range f.Support {
		switch x := ix.obs[id].Detail.Message.Reported; x.State {
		case investigation.ReasonStated:
			r := &intelReported{State: string(x.State), Text: x.Text, Kubernetes: true}
			if x.Redacted {
				r.Note = "Sensitive or bulky parts were removed."
			}
			return r
		case investigation.ReasonWithheld:
			return &intelReported{State: string(x.State), Kubernetes: true,
				Note: "Kubernetes reports a message, but OpsCart withheld it because it could not be shown safely."}
		}
	}
	return nil
}

// otherReports are the further failures the finding's log reports whose
// relation to it is unknown.
func (ix intelIndex) otherReports(f investigation.Finding) []intelFinding {
	var out []intelFinding
	for _, limit := range f.Limits {
		if limit.Code != investigation.GapMultipleFailures {
			continue
		}
		for _, id := range limit.Support {
			if o, ok := ix.obs[id]; ok && o.Code == investigation.CodeApplicationFailure {
				out = append(out, intelFinding{Title: failureTitle(o.Detail), Summary: failureBrief(o.Detail), FromLogs: true,
					Reported: newIntelReported(o.Detail, "")})
			}
		}
	}
	return out
}
