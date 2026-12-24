package diageval

import "testing"

func shown(texts ...string) []Block {
	var out []Block
	for _, s := range texts {
		out = append(out, Block{Text: s, Default: true})
	}
	return out
}

// Scattered or partial keywords do not make an explanation.
func TestScoreReason(t *testing.T) {
	in := Incident{Reason: fact("settlement window;closed"), Primary: []int{0}}
	for name, tc := range map[string]struct {
		blocks []Block
		want   Outcome
	}{
		"stated":              {shown("The settlement window for today is closed"), Correct},
		"other wording":       {shown("closed: Settlement-date 7, settlement window B"), Correct},
		"one keyword":         {shown("An error closed the application"), Partial},
		"scattered":           {shown("Settlement window job", "The connection closed"), Partial},
		"inside another word": {shown("resettlement windowing enclosed"), Incorrect},
		"only in the details": {[]Block{{Text: "settlement window closed"}}, Partial},
		"generic":             {shown("Check the application logs"), Incorrect},
	} {
		if got := Score(in, Observed{Blocks: tc.blocks, Line: -1})[MReason]; got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	one := Incident{Reason: fact("vault"), Primary: []int{0}}
	if got := Score(one, Observed{Blocks: shown("default")})[MReason]; got != Incorrect {
		t.Errorf("one term inside a word: %s", got)
	}
}

func TestScoreClaims(t *testing.T) {
	log := Observed{FromLog: true, Line: 0}
	with := func(action string, texts ...string) Observed {
		o := log
		o.Action, o.Blocks = action, shown(texts...)
		return o
	}
	in := Incident{Primary: []int{0}, Reason: fact("quota"), Forbid: []string{"is healthy"}}
	for name, tc := range map[string]struct {
		in     Incident
		o      Observed
		metric Metric
		want   Outcome
	}{
		"claimed cause":          {in, with("", "This failure caused the restarts."), MCausal, Unsupported},
		"cause left open":        {in, with("", "Not established: whether this failure caused the restarts."), MCausal, Correct},
		"forbidden claim":        {in, with("", "The cluster is healthy"), MCausal, Unsupported},
		"changing action":        {in, with("Rotate the client secret."), MRemediation, Unsupported},
		"reading action":         {in, with("Check the quota."), MRemediation, Correct},
		"denied reason":          {in, with("", "The report does not say why it failed."), MDenial, Unsupported},
		"only uninterpreted":     {in, with("", "OpsCart recognized no failure it can interpret."), MDenial, Correct},
		"drill called genuine":   {Incident{Simulated: true}, with("", "The client secret expired."), MSimulated, Unsupported},
		"drill missed":           {Incident{Simulated: true}, with("", "Exit code 1"), MSimulated, Incorrect},
		"drill identified":       {Incident{Simulated: true}, with("", "A simulated expired secret."), MSimulated, Correct},
		"control with a finding": {Incident{Abstain: true, Negative: true}, with("", "x"), MAbstention, Incorrect},
		"recovered promoted":     {Incident{Recovered: []int{0}}, log, MRecovered, Unsupported},
	} {
		if got := Score(tc.in, tc.o)[tc.metric]; got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	quoted := with("")
	quoted.Blocks = []Block{{Text: "row 3 said the cluster is healthy", Default: true, Reported: true}}
	if got := Score(in, quoted)[MCausal]; got != Correct {
		t.Errorf("the application's quoted words were read as a conclusion: %s", got)
	}
}
