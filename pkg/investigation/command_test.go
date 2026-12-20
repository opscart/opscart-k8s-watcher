package investigation

import (
	"strings"
	"testing"
)

// Rules propose commands only as structured fields naming the
// recommendation's own pod and namespace; no summary embeds shell text.
func TestRecommendationCommands(t *testing.T) {
	for _, f := range pods() {
		for _, c := range []Case{
			checkoutCase(f, -200),
			f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90), f.waiting("app", "CrashLoopBackOff", 3)),
			f.newCase(f.unscheduled(), f.failedScheduling(10), f.blocker(BlockerUnboundClaim, "", 0)),
		} {
			r := mustMatch(t, DiagnoseKubernetes, c)
			commands := 0
			for _, a := range r.Recommendations {
				if strings.Contains(a.Summary, "kubectl") || strings.Contains(a.Summary, "--context") {
					t.Errorf("%s summary embeds a command: %q", a.Code, a.Summary)
				}
				if a.Command != (Command{}) {
					commands++
					if a.Command.Namespace != a.Target.Namespace {
						t.Errorf("%s command %+v", a.Code, a.Command)
					}
				}
			}
			if commands == 0 {
				t.Errorf("%s: no command proposed", f.name())
			}
		}
	}
}

// Validate refuses a command that names another pod or namespace, or that
// is not a shape the rules build.
func TestRecommendationCommandValidation(t *testing.T) {
	f := pods()[0]
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
		f.waiting("app", "CrashLoopBackOff", 3)))
	i := -1
	for j, a := range r.Recommendations {
		if a.Code == ActionInspectRunLogs {
			i = j
		}
	}
	base := r.Recommendations[i].Command
	for name, mutate := range map[string]func(*Command){
		"other pod":            func(c *Command) { c.Name = "other-pod" },
		"other namespace":      func(c *Command) { c.Namespace = "kube-system" },
		"other container":      func(c *Command) { c.Container = "sidecar" },
		"shell metacharacters": func(c *Command) { c.Container = "app;rm" },
		"upper case":           func(c *Command) { c.Name = strings.ToUpper(c.Name) },
		"unknown verb":         func(c *Command) { c.Verb = "exec" },
		"unknown kind":         func(c *Command) { c.Kind = "secret" },
		"describe container":   func(c *Command) { c.Verb = VerbDescribe },
		"logs without pod":     func(c *Command) { c.Name = "" },
	} {
		bad := r
		bad.Recommendations = append([]Recommendation(nil), r.Recommendations...)
		c := base
		mutate(&c)
		bad.Recommendations[i].Command = c
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: command %+v accepted", name, c)
		}
	}
	ok := r
	ok.Recommendations = append([]Recommendation(nil), r.Recommendations...)
	ok.Recommendations[i].Command = Command{Verb: VerbDescribe, Kind: "pvc", Namespace: base.Namespace}
	if err := ok.Validate(); err != nil {
		t.Errorf("namespace claim description refused: %v", err)
	}
}
