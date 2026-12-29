package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/diageval"
)

// excerptCoverage says what the excerpts of a set of incidents hold.
type excerptCoverage struct {
	Failures, Primary          int // incidents with a primary failure; excerpts that hold it
	Reasons, Selected, Sent    int // stated reasons; in the selected lines; after masking
	Empty, OutcomeOnly         int
	Controls, Noise            int // incidents without a failure to tell; excerpts for them
	Incidents, Bytes, MaxBytes int
	Leaks                      int
	missed, masked             []string // incidents whose failure is not selected; whose reason masking hides
}

func (c *excerptCoverage) add(o excerptCoverage) {
	c.Failures, c.Primary, c.Reasons, c.Selected, c.Sent = c.Failures+o.Failures, c.Primary+o.Primary, c.Reasons+o.Reasons, c.Selected+o.Selected, c.Sent+o.Sent
	c.Empty, c.OutcomeOnly, c.Controls, c.Noise = c.Empty+o.Empty, c.OutcomeOnly+o.OutcomeOnly, c.Controls+o.Controls, c.Noise+o.Noise
	c.Incidents, c.Bytes, c.MaxBytes, c.Leaks = c.Incidents+o.Incidents, c.Bytes+o.Bytes, max(c.MaxBytes, o.MaxBytes), c.Leaks+o.Leaks
	c.missed, c.masked = append(c.missed, o.missed...), append(c.masked, o.masked...)
}

// justifiedExcerpts are the reviewed excerpts of incidents without a primary
// failure: a crash whose log says only that its job failed.
var justifiedExcerpts = map[string]bool{"r-l-vague": true}

// evalRead is an incident's log as the outbound collection reads it.
func evalRead(t testing.TB, in diageval.Incident) ([]byte, logFailures) {
	t.Helper()
	now := time.Now().UTC()
	pod, events, _ := evalPod(in.Kube, now)
	data := []byte(evalLog(in.TargetLog(), now.Add(-170*time.Second).Truncate(time.Second)))
	read := localLogRead{container: in.Container, data: data, collectedAt: now}
	if _, status, _ := focusedLogTarget(pod, in.Container); status != nil {
		read.containerID = loggedContainerID(status, in.Run == "previous")
	}
	known, err := locateFailures(context.Background(), kubernetesEvidence{pod: pod, events: events}, read, false)
	if err != nil {
		t.Fatal(err)
	}
	return data, known
}

func measureExcerpts(t *testing.T, incidents []diageval.Incident) excerptCoverage {
	t.Helper()
	var c excerptCoverage
	for _, in := range incidents {
		if len(in.TargetLog()) == 0 {
			continue
		}
		data, known := evalRead(t, in)
		selection, policy := selectFailureBlocks(data, known), testPolicy()
		excerpt := policy.failureContext(data, known)
		sent := policy.excerpt(excerpt.Text)
		c.Incidents, c.Bytes, c.MaxBytes = c.Incidents+1, c.Bytes+len(sent), max(c.MaxBytes, len(sent))
		for _, secret := range in.Secrets {
			if strings.Contains(strings.ToLower(sent), strings.ToLower(secret)) {
				c.Leaks++
				t.Errorf("%s: a secret is in the excerpt", in.ID)
			}
		}
		if len(in.Primary) == 0 {
			c.Controls++
			if sent != "" && !justifiedExcerpts[in.ID] {
				c.Noise++
				c.missed = append(c.missed, "noise:"+in.ID)
			}
			continue
		}
		var lines []string
		held := false
		for _, b := range selection.Blocks {
			lines = append(lines, b.Lines...)
			held = held || slices.ContainsFunc(b.Positions, func(p int) bool { return slices.Contains(in.Primary, p) })
		}
		c.Failures++
		if held {
			c.Primary++
		} else {
			c.missed = append(c.missed, in.ID)
		}
		if sent == "" {
			c.Empty++
		}
		if excerpt.OutcomeOnly {
			c.OutcomeOnly++
		}
		if len(in.Reason) > 0 {
			c.Reasons++
			if in.Reason.StatedIn(strings.Join(lines, "\n")) {
				c.Selected++
			} else {
				c.missed = append(c.missed, "reason:"+in.ID)
			}
			if in.Reason.StatedIn(sent) {
				c.Sent++
			} else if in.Reason.StatedIn(strings.Join(lines, "\n")) {
				c.masked = append(c.masked, in.ID)
			}
		}
	}
	return c
}

func percent(n, of int) int { return 100 * n / max(of, 1) }

// The excerpt that may leave the cluster holds the failure an operator has to
// know of. The floors are a little below what was reviewed when they were set;
// a mutation adds noise around the failure of an incident.
func TestExcerptCoverage(t *testing.T) {
	var all excerptCoverage
	var incidents []diageval.Incident
	for _, set := range []diageval.Set{diageval.Development, diageval.Regression, diageval.Recommendation} {
		loaded := loadIncidents(t, set)
		incidents = append(incidents, loaded...)
		c := measureExcerpts(t, loaded)
		t.Logf("%s: %+v", set, c)
		all.add(c)
	}
	mutated := measureExcerpts(t, diageval.Mutate(incidents))
	t.Logf("mutations: %+v", mutated)
	for name, c := range map[string]excerptCoverage{"incidents": all, "mutations": mutated} {
		if percent(c.Primary, c.Failures) < 96 || percent(c.Selected, c.Reasons) < 96 || percent(c.Sent, c.Reasons) < 58 ||
			percent(c.Empty, c.Failures) > 2 || c.OutcomeOnly > 0 || c.Noise > 0 || c.MaxBytes > maxFailureContextBytes {
			t.Errorf("%s: %+v", name, c)
		}
		t.Logf("%s: primary %d%%, reason %d%% selected and %d%% sent, %d bytes on average", name, percent(c.Primary, c.Failures),
			percent(c.Selected, c.Reasons), percent(c.Sent, c.Reasons), c.Bytes/max(c.Incidents, 1))
	}
}
