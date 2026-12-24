package secondopinion

import (
	"slices"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Context is one local investigation, separated by how much each part
// establishes. It holds the investigation's own records, which carry their
// evidence identity, source, strength, run and time; it parses nothing, reads
// nothing and adds no conclusion. It lives as long as the request that built
// it and is never serialized: the application's words inside it are excluded
// from serialization (investigation.ReportedReason).
type Context struct {
	Kubernetes  []investigation.Observation // observed by Kubernetes or read from the pod specification
	Application []investigation.Observation // reported by the application; the primary failure first
	Reading     investigation.Finding       // OpsCart's interpretation: derived from the above, not further evidence
	Check       *investigation.Recommendation
	Verify      *investigation.Recommendation
	Unverified  []investigation.FindingCode // Kubernetes findings whose relation to the reported failure is open
	Missing     []investigation.GapCode     // evidence the investigation did not have
}

// NewContext separates l. It reports false when no local rule applied.
func NewContext(l investigation.Local) (Context, bool) {
	r := l.Result
	if !l.Matched || len(r.Findings) == 0 {
		return Context{}, false
	}
	c := Context{Reading: r.Findings[0]}
	related := map[string]bool{}
	for _, g := range c.Reading.Limits {
		if g.Code == investigation.GapMultipleFailures {
			for _, id := range g.Support {
				related[id] = true
			}
		}
	}
	var others []investigation.Observation
	for _, o := range r.Evidence {
		switch {
		case o.Source == investigation.SourceDerived || o.Source == investigation.SourceRunbook:
		case o.Source != investigation.SourceContainerLog:
			c.Kubernetes = append(c.Kubernetes, o)
		case o.Code == investigation.CodeLogRead:
		case slices.Contains(c.Reading.Support, o.ID):
			c.Application = append(c.Application, o)
		case related[o.ID], c.Reading.Code != investigation.FindingApplicationFailure && o.Code == investigation.CodeApplicationFailure:
			others = append(others, o) // also one the reading does not rest on, such as a simulated failure
		}
	}
	c.Application = append(c.Application, others...)
	pick := func(i int) *investigation.Recommendation {
		if i < 0 || i >= len(r.Recommendations) {
			return nil
		}
		return &r.Recommendations[i]
	}
	c.Check, c.Verify = pick(l.Decision.Action), pick(l.Decision.Verify)
	code := map[string]investigation.FindingCode{}
	for _, f := range r.Findings {
		code[f.ID] = f.Code
	}
	for _, rel := range l.Relations {
		if rel.Application == c.Reading.ID && rel.Kind == investigation.RelationPossible {
			c.Unverified = append(c.Unverified, code[rel.Kubernetes])
		}
	}
	if c.Reading.Code != investigation.FindingApplicationFailure && len(c.Application) > 0 {
		c.Unverified = append(c.Unverified, c.Reading.Code)
	}
	for _, g := range slices.Concat(c.Reading.Limits, r.Gaps) {
		if g.Code != investigation.GapCauseUnverified && !slices.Contains(c.Missing, g.Code) {
			c.Missing = append(c.Missing, g.Code)
		}
	}
	return c, true
}

// Failure is the first failure the application reported, whether or not the
// reading rests on it.
func (c Context) Failure() (investigation.Observation, bool) {
	if len(c.Application) == 0 || c.Application[0].Code != investigation.CodeApplicationFailure {
		return investigation.Observation{}, false
	}
	return c.Application[0], true
}
