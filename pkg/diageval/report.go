package diageval

import (
	"fmt"
	"slices"
	"strings"
)

// Report is the machine-readable result of one evaluation run.
type Report struct {
	Commit         string           `json:"commit"`
	FixtureVersion string           `json:"fixture_version"`
	Groups         map[string]Group `json:"groups"`
	Results        []Result         `json:"results"`
}

// Group aggregates the results of one set and kind of incident.
type Group struct {
	Incidents      int              `json:"incidents"`
	Families       int              `json:"families"`
	FalsePositives []string         `json:"false_positives"`
	FalseNegatives []string         `json:"false_negatives"`
	Metrics        map[Metric]Tally `json:"metrics"`
}

// Tally counts the outcomes of one metric over its eligible incidents.
type Tally struct {
	Eligible int             `json:"eligible"`
	Good     int             `json:"good"` // correct or appropriately abstained
	Outcomes map[Outcome]int `json:"outcomes"`
}

// Rate is the share of eligible incidents with a good outcome, in percent.
func (t Tally) Rate() float64 {
	if t.Eligible == 0 {
		return 0
	}
	return 100 * float64(t.Good) / float64(t.Eligible)
}

// Result is one judged incident with what was shown for it.
type Result struct {
	ID         string             `json:"id"`
	Set        Set                `json:"set"`
	Kind       string             `json:"kind"`
	Family     string             `json:"family"`
	Category   string             `json:"category"`
	Runtime    string             `json:"runtime"`
	Unfamiliar bool               `json:"unfamiliar"`
	Outcomes   map[Metric]Outcome `json:"outcomes"`
	Line       int                `json:"line"`
	Shown      []string           `json:"shown"`
	Action     string             `json:"action"`
	Verify     string             `json:"verify,omitempty"`
	FP         bool               `json:"false_positive"`
	FN         bool               `json:"false_negative"`
}

// Judge scores one incident and keeps what was shown by default.
func Judge(in Incident, o Observed) Result {
	r := Result{ID: in.ID, Set: in.Set, Kind: in.Kind(), Family: in.Family, Category: in.Category, Runtime: in.Runtime,
		Unfamiliar: in.Unfamiliar, Outcomes: Score(in, o), Line: o.Line, Action: o.Action,
		FP: FalsePositive(in, o), FN: FalseNegative(in, o)}
	if in.Set == Recommendation || in.Subject != nil {
		r.Verify = o.Verify
		for m, outcome := range Usefulness(in, o) {
			r.Outcomes[m] = outcome
		}
	}
	for _, b := range o.Blocks {
		if b.Default {
			r.Shown = append(r.Shown, b.Text)
		}
	}
	return r
}

// NewReport aggregates results per set, with distinct incidents (controls
// included), format variations and mutations apart.
func NewReport(commit, version string, results []Result) Report {
	rep := Report{Commit: commit, FixtureVersion: version, Groups: map[string]Group{}, Results: results}
	families := map[string]map[string]bool{}
	for _, r := range results {
		kind := "distinct"
		if r.Kind == "format-variation" || r.Kind == "mutation" {
			kind = r.Kind
		}
		for _, key := range []string{string(r.Set) + "/" + kind, string(r.Set) + "/" + kind + "/" + r.Category} {
			g, ok := rep.Groups[key]
			if !ok {
				g.Metrics, families[key] = map[Metric]Tally{}, map[string]bool{}
			}
			g.Incidents++
			families[key][r.Family] = true
			g.Families = len(families[key])
			if r.FP {
				g.FalsePositives = append(g.FalsePositives, r.ID)
			}
			if r.FN {
				g.FalseNegatives = append(g.FalseNegatives, r.ID)
			}
			for m, outcome := range r.Outcomes {
				if outcome == NotApplicable {
					continue
				}
				t := g.Metrics[m]
				if t.Outcomes == nil {
					t.Outcomes = map[Outcome]int{}
				}
				t.Eligible++
				t.Outcomes[outcome]++
				if outcome == Correct || outcome == Abstained {
					t.Good++
				}
				g.Metrics[m] = t
			}
			rep.Groups[key] = g
		}
	}
	return rep
}

// Table renders the groups without a category as a Markdown table.
func (r Report) Table() string {
	var keys []string
	for key := range r.Groups {
		if strings.Count(key, "/") == 1 {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("| metric |")
	for _, k := range keys {
		fmt.Fprintf(&b, " %s (%d) |", k, r.Groups[k].Incidents)
	}
	b.WriteString("\n|---|" + strings.Repeat("---|", len(keys)) + "\n")
	for _, m := range slices.Concat(Metrics, UsefulnessMetrics) {
		if slices.Contains(UsefulnessMetrics, m) && !slices.ContainsFunc(keys, func(k string) bool { return r.Groups[k].Metrics[m].Eligible > 0 }) {
			continue
		}
		fmt.Fprintf(&b, "| %s |", m)
		for _, k := range keys {
			t := r.Groups[k].Metrics[m]
			if t.Eligible == 0 {
				b.WriteString(" – |")
				continue
			}
			fmt.Fprintf(&b, " %d/%d (%.0f%%) |", t.Good, t.Eligible, t.Rate())
		}
		b.WriteString("\n")
	}
	for _, row := range []struct {
		name string
		of   func(Group) int
	}{{"false positives", func(g Group) int { return len(g.FalsePositives) }}, {"false negatives", func(g Group) int { return len(g.FalseNegatives) }}} {
		fmt.Fprintf(&b, "| %s |", row.name)
		for _, k := range keys {
			fmt.Fprintf(&b, " %d |", row.of(r.Groups[k]))
		}
		b.WriteString("\n")
	}
	return b.String()
}
