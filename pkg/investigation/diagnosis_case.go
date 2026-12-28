package investigation

import (
	"slices"
	"time"
)

// Case is the structured evidence one diagnostic rule reads: the investigated
// subject and its normalized observations in collection order. Rules prefer
// the first or the latest item by that order where they say so. Adapters build
// a Case from Kubernetes metadata, snapshots and structured classifiers;
// rules read no cluster, log, setting or provider.
//
// Each Diagnose function validates the whole Case, returns an error wrapping
// ErrForeignCluster or ErrInvalidInput for invalid evidence, returns matched
// false without a Result when its rule does not apply, and otherwise returns
// a Result that passes Validate and cites only the observations it used.
type Case struct {
	ID         string
	Target     Target // the subject: no run, as for a Result
	Generation uint64
	CapturedAt time.Time
	AssessedAt time.Time
	Evidence   []Observation
	// Selections are the failures already selected in log reads, from more than
	// Evidence holds (SelectFailure). A read without one is selected from Evidence.
	Selections []FailureSelection
}

// shell is the Result a Case would produce before any rule adds to it.
func (c Case) shell() Result {
	return Result{ID: c.ID, Target: c.Target, Generation: c.Generation,
		CapturedAt: c.CapturedAt, AssessedAt: c.AssessedAt, Evidence: c.Evidence}
}

func (c Case) validate() error {
	r := c.shell()
	if err := r.validHeader(); err != nil {
		return err
	}
	evidence, err := r.indexEvidence()
	if err != nil {
		return err
	}
	for _, s := range c.Selections {
		if !s.valid(evidence) {
			return invalid("failure selection")
		}
	}
	return nil
}

// first returns the earliest observation that matches.
func (c Case) first(match func(Observation) bool) (Observation, bool) {
	i := slices.IndexFunc(c.Evidence, match)
	if i < 0 {
		return Observation{}, false
	}
	return c.Evidence[i], true
}

// latest returns the last observation in collection order that matches.
func (c Case) latest(match func(Observation) bool) (Observation, bool) {
	for i := len(c.Evidence) - 1; i >= 0; i-- {
		if match(c.Evidence[i]) {
			return c.Evidence[i], true
		}
	}
	return Observation{}, false
}

// conclude assembles and validates a rule's Result. Evidence keeps the
// Case's order and holds only cited observations, copied so the Result
// shares no storage with the Case.
func (c Case) conclude(outcome Outcome, findings []Finding, actions []Recommendation,
	gaps []Gap) (Result, bool, error) {
	cited := map[string]bool{}
	for _, f := range findings {
		markCited(cited, f.Support, f.Limits)
	}
	for _, a := range actions {
		markCited(cited, a.Support, a.Limits)
	}
	markCited(cited, nil, gaps)
	r := c.shell()
	r.Evidence = nil
	for _, o := range c.Evidence {
		if cited[o.ID] {
			o.Support = slices.Clone(o.Support)
			r.Evidence = append(r.Evidence, o)
		}
	}
	r.Findings, r.Recommendations, r.Gaps = findings, actions, gaps
	r.Stop, r.Outcome = StopComplete, outcome
	if err := r.Validate(); err != nil {
		return Result{}, false, err
	}
	return r, true, nil
}

func markCited(cited map[string]bool, ids []string, gaps []Gap) {
	for _, id := range ids {
		cited[id] = true
	}
	for _, g := range gaps {
		for _, id := range g.Support {
			cited[id] = true
		}
	}
}

// weakest is the strength a finding may claim from its support: that of its
// weakest observation (supportedStrength).
func weakest(support ...Observation) Strength {
	s := support[0].Strength
	for _, o := range support[1:] {
		if strengthRank(o.Strength) < strengthRank(s) {
			s = o.Strength
		}
	}
	return s
}

func ids(obs ...Observation) []string {
	out := make([]string, len(obs))
	for i, o := range obs {
		out[i] = o.ID
	}
	return out
}

func gap(code GapCode, support ...Observation) Gap {
	return Gap{Code: code, Support: ids(support...)}
}
