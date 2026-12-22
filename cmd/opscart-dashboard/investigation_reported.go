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
	Interpreted bool   `json:"interpreted"` // OpsCart recognizes the condition it states
	Truncated   bool   `json:"truncated,omitempty"`
	Redacted    bool   `json:"redacted,omitempty"`
}

// reportedReason is the reason of the application failure f restates.
func reportedReason(r investigation.Result, f investigation.Finding) *diagReported {
	o, ok := newIntelIndex(r).cited(f, investigation.CodeApplicationFailure)
	if !ok || f.Code != investigation.FindingApplicationFailure || o.Detail.Failure.Reported.State == investigation.ReasonUnknown {
		return nil
	}
	x := o.Detail.Failure.Reported
	return &diagReported{State: string(x.State), Text: x.Text, Context: x.Context, Truncated: x.Truncated, Redacted: x.Redacted,
		Interpreted: o.Detail.Failure.Condition != investigation.ConditionNone}
}

// intelReported is a reported reason in the panel. Text and Context are the
// application's words; Note is OpsCart's, and says what the operator is not
// seeing or that OpsCart does not understand the reason.
type intelReported struct {
	State, Text, Context, Note string
}

func newIntelReported(d investigation.Detail) *intelReported {
	x := d.Failure.Reported
	r := &intelReported{State: string(x.State), Text: x.Text, Context: x.Context}
	var notes []string
	switch x.State {
	case investigation.ReasonStated:
		if d.Failure.Condition == investigation.ConditionNone {
			notes = append(notes, "OpsCart shows this reason as reported; it does not interpret this kind of failure.")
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

func (ix intelIndex) reported(f investigation.Finding) *intelReported {
	if f.Code != investigation.FindingApplicationFailure {
		return nil
	}
	o, ok := ix.cited(f, investigation.CodeApplicationFailure)
	if !ok {
		return nil
	}
	return newIntelReported(o.Detail)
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
					Reported: newIntelReported(o.Detail)})
			}
		}
	}
	return out
}
