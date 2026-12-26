package investigation

import "slices"

// Certainty is how firmly a rule holds the conclusion a finding states. It is
// apart from Strength, which never exceeds the weakest cited evidence: a
// conclusion that the pod specification confirms can still rest on a failure
// that only the application reported. Empty says nothing beyond the finding.
type Certainty string

const (
	// CertaintyConfirmed: the pod specification or status states the
	// concluded fact, and the finding leaves no cause unverified.
	CertaintyConfirmed Certainty = "confirmed"
	// CertaintyProbable: the evidence fits one conclusion and lacks a part
	// that would confirm it, which the finding's limits name.
	CertaintyProbable Certainty = "probable"
)

// validCertainty keeps a finding's certainty consistent with its limits: a
// probable conclusion names what is missing, and a confirmed one leaves no
// cause open.
func validCertainty(f Finding) bool {
	switch f.Certainty {
	case "":
		return true
	case CertaintyProbable:
		return len(f.Limits) > 0
	case CertaintyConfirmed:
		return !slices.ContainsFunc(f.Limits, func(g Gap) bool { return g.Code == GapCauseUnverified })
	}
	return false
}
