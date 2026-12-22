package investigation

import "strings"

// ReasonState says whether a failure report explains itself. The states are
// never conflated: an explanation that was withheld is not a missing one,
// and an explanation OpsCart does not understand is still stated.
type ReasonState string

const (
	ReasonUnknown  ReasonState = ""         // not examined
	ReasonStated   ReasonState = "stated"   // Text holds the application's explanation
	ReasonAbsent   ReasonState = "absent"   // the report was examined and holds no explanation
	ReasonWithheld ReasonState = "withheld" // it holds one that could not be shown safely
)

// Bounds of a reported reason. MaxReason holds the longest single-cause
// message of the evaluation corpus with room to spare, about four lines of
// the panel; MaxReasonContext one short sentence.
const (
	MaxReason        = 480
	MaxReasonContext = 200
)

// ReportedReason is the application's own explanation of a failure: its
// words with credentials masked, identifiers replaced and dumps removed, on
// one line and within bounds. It is evidence, not a conclusion of OpsCart:
// no rule may treat it as verified, and no summary repeats it. It exists
// only in the request that read the log. It is excluded from serialized
// observations, so a consumer that shows it does so deliberately.
type ReportedReason struct {
	State     ReasonState
	Text      string // set only when State is ReasonStated
	Context   string // the message of the wrapper or log record that reported it, when that adds to Text
	Truncated bool   // the middle or end was cut
	Redacted  bool   // part of it was masked, replaced or removed
}

func (r ReportedReason) valid() bool {
	switch r.State {
	case ReasonStated:
		return validReasonText(r.Text, MaxReason) && (r.Context == "" || validReasonText(r.Context, MaxReasonContext))
	case ReasonUnknown, ReasonAbsent, ReasonWithheld:
		return r.Text == "" && r.Context == ""
	}
	return false
}

func validReasonText(s string, limit int) bool {
	return strings.TrimSpace(s) != "" && len(s) <= limit && strings.ToValidUTF8(s, "") == s &&
		!strings.ContainsFunc(s, lineBreaking)
}
