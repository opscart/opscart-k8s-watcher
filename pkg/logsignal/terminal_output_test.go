package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// ended observes a log of a run that ended as given.
func ended(how Ending, records ...string) (Reading, []investigation.Observation) {
	r := read("app", investigation.RecencyPrevious)
	r.Ending = how
	got := observe(r, records...)
	var out []investigation.Observation
	for _, o := range got.Observations {
		if o.Code == investigation.CodeApplicationFailure {
			out = append(out, o)
		}
	}
	return got, out
}

// The last plain output of a failed run that states a problem is what the
// application reported. Nothing marks it as an error, and it says so.
func TestClosingFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		records []string
		want    string
	}{
		"plain sentence":     {[]string{"loading orchards", "orchard 12 has no irrigation plan for spring"}, "orchard 12 has no irrigation plan for spring"},
		"no known word":      {[]string{"loom ready", "weft count 41 must stay under 40"}, "weft count 41 must stay under 40"},
		"program prefix":     {[]string{"kilnd: warming up", "kilnd: glaze recipe is unsigned"}, "glaze recipe is unsigned"},
		"two lines":          {[]string{"glaze recipe is unsigned", "refusing to fire anything"}, "glaze recipe is unsigned / refusing to fire anything"},
		"before the goodbye": {[]string{"glaze recipe is unsigned", "", "closing pool", "bye"}, "glaze recipe is unsigned"},
		"before usage":       {[]string{"glaze recipe is unsigned", "Usage: kiln [options]", "Run 'kiln --help' for more information"}, "glaze recipe is unsigned"},
		"amid heartbeats": {[]string{"heartbeat 1 without peers", "heartbeat 2 without peers", "glaze recipe is unsigned", "heartbeat 3 without peers"},
			"glaze recipe is unsigned"},
		"at info level":     {[]string{"INFO starting", "INFO glaze recipe is unsigned"}, "glaze recipe is unsigned"},
		"inline exception":  {[]string{"starting", "Aborting due to com.example.GlazeRefused: recipe is unsigned"}, "Aborting due to com.example.GlazeRefused: recipe is unsigned"},
		"structured record": {[]string{`{"when":"x","sev":"notice","txt":"kiln stays cold","because":"glaze recipe is unsigned"}`}, "kiln stays cold: glaze recipe is unsigned"},
	} {
		got, obs := ended(EndingFailed, tc.records...)
		if len(obs) != 1 || !strings.Contains(obs[0].Detail.Failure.Reported.Text, tc.want) || !obs[0].Detail.Failure.Unlabelled {
			t.Errorf("%s: %d failures %+v output %+v", name, len(obs), obs, got.Output)
		}
		if got.Output.State != investigation.ReasonUnknown {
			t.Errorf("%s: also shown as output: %+v", name, got.Output)
		}
	}
}

// Output that states no problem, or a run that did not fail on its own, is
// kept as an uninterpreted excerpt and never read as a failure.
func TestLastOutputIsNotAFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		how     Ending
		records []string
		want    string // of the excerpt; empty means none
	}{
		"progress only":       {EndingFailed, []string{"loading orchards", "opened ledger"}, "loading [REDACTED] / opened ledger"},
		"counts no problem":   {EndingFailed, []string{"12 rows written, 0 errors", "finished without warnings"}, "12 rows written"},
		"says all is well":    {EndingFailed, []string{"the error budget is fine"}, "the error budget is fine"},
		"stopped by a signal": {EndingStopped, []string{"glaze recipe is unsigned"}, "glaze recipe is unsigned"},
		"exited with 0":       {EndingClean, []string{"nothing left to fire"}, "nothing left to fire"},
		"running, unready":    {EndingUnready, []string{"waiting for glaze approval"}, "waiting for [REDACTED] approval"},
		"running and ready":   {EndingHealthy, []string{"glaze recipe is unsigned"}, ""},
		"ending unknown":      {EndingUnknown, []string{"glaze recipe is unsigned"}, ""},
		"only noise":          {EndingFailed, []string{"-----", "bye", "  at com.example.Kiln.fire(Kiln.java:4)", "====="}, ""},
		"only shutdown":       {EndingFailed, []string{"shutting down", "server stopped"}, ""},
		"licence":             {EndingFailed, []string{"Copyright 2026 Kiln Makers", "This program comes with no warranty"}, ""},
		"carries on":          {EndingFailed, []string{"glaze cache missing, continuing without it"}, ""},
	} {
		got, obs := ended(tc.how, tc.records...)
		if len(obs) != 0 || (tc.want == "") != (got.Output.State == investigation.ReasonUnknown) || !strings.Contains(got.Output.Text, tc.want) {
			t.Errorf("%s: failures %+v output %+v", name, obs, got.Output)
		}
	}
}

// Last output explains a run only when no report does. A failure the
// application worked on after, or recovered from, is no explanation.
func TestClosingFailureBesideReports(t *testing.T) {
	const closing = "glaze recipe is unsigned"
	for name, tc := range map[string]struct {
		records []string
		reasons []string // expected, in any order
	}{
		"fatal error first": {[]string{"FATAL cannot open kiln door", "cooling fans were not ready"}, []string{"cannot open kiln door"}},
		"worked on after":   {[]string{"ERROR cannot read humidity sensor 4", "INFO processed batch 7", closing}, []string{"humidity sensor", closing}},
		"declared optional": {[]string{"ERROR cannot read humidity sensor 4", "humidity is optional, going on", closing}, []string{"humidity sensor", closing}},
		"recovered":         {[]string{"ERROR cannot reach broker clay-1", "INFO reconnected to broker clay-1", closing}, []string{"clay-1", closing}},
	} {
		_, obs := ended(EndingFailed, tc.records...)
		if len(obs) != len(tc.reasons) {
			t.Errorf("%s: %d failures: %+v", name, len(obs), obs)
			continue
		}
		all := ""
		for _, o := range obs {
			all += o.Detail.Failure.Reported.Text + "\n"
		}
		for _, want := range tc.reasons {
			if !strings.Contains(all, want) {
				t.Errorf("%s: no %q in %q", name, want, all)
			}
		}
		if len(obs) > 1 {
			f := diagnose(t, obs).Findings[0]
			if o := obs[len(obs)-1]; f.Support[0] != o.ID {
				t.Errorf("%s: primary cites %v, want %s", name, f.Support, o.ID)
			}
		}
	}
}

// Unmarked output is untrusted text that no logger bounded: it is masked,
// withheld when it cannot be, and short.
func TestLastOutputPrivacy(t *testing.T) {
	const value = "Vq7-marmot-81x"
	for name, line := range map[string]string{
		"label":             "password : " + value + " was turned down",
		"label after text":  "vault said no, api_key=" + value,
		"sentence":          "the password " + value + " is not accepted",
		"address":           "cannot use amqp://kiln:" + value + "@clay.example.test/fire",
		"bearer":            "peer refused Authorization: Bearer " + value,
		"structured":        `{"txt":"vault said no","password":"` + value + `","because":"it is wrong"}`,
		"structured prose":  `{"txt":"vault said no to password ` + value + `"}`,
		"control character": "pass\x00word=" + value + " is not accepted",
		"private key":       "-----BEGIN PRIVATE KEY----- " + value + " is not accepted",
	} {
		for _, how := range []Ending{EndingFailed, EndingStopped, EndingClean, EndingUnready} {
			got, obs := ended(how, "starting", line)
			text := got.Output.Text
			for _, o := range obs {
				d := o.Detail
				text += strings.Join([]string{d.Reason, d.Operation, d.Dependency, d.Host, d.Failure.Named, d.Failure.Reported.Text, d.Failure.Reported.Context,
					d.Failure.Statement.Subject, d.Failure.Statement.State, d.Failure.Statement.Other}, "\n")
			}
			if strings.Contains(text, value) || strings.Contains(text, "marmot") {
				t.Errorf("%s (%s) shows the value: %q", name, how, text)
			}
		}
	}
	long := strings.Repeat("glaze recipe is unsigned and ", 400)
	got, obs := ended(EndingFailed, long)
	if len(obs) != 1 || len(obs[0].Detail.Failure.Reported.Text) > investigation.MaxReason || got.Output.Text != "" {
		t.Errorf("%d failures, %+v", len(obs), got.Output)
	}
}
