package logsignal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// times repeats a record; every %d is replaced by the repetition's number.
func times(n int, record string) []string {
	var out []string
	for i := range n {
		out = append(out, strings.ReplaceAll(record, "%d", fmt.Sprint(i+1)))
	}
	return out
}

func join(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

var warnTide = "2026-12-01 10:00:0%d WARN  TideClient - Unable to reach tide-gauge.harbour.svc:7070: connection refused"

// A failed operation that no record marks as an error counts when it keeps
// failing and nothing later says it works. What the application does with
// other services proves nothing about this one.
func TestRepeatedOperations(t *testing.T) {
	busy := times(9, `2026-12-01 10:01:0%d INFO  Http - "POST /berths" 201 in 1%d ms`)
	paid := []string{"2026-12-01 10:01:20 INFO  Billing - invoice transfer succeeded"}
	for name, tc := range map[string]struct {
		how   Ending
		lines []string
		host  string
		count int
	}{
		"unready":                     {EndingUnready, times(5, warnTide), "tide-gauge.harbour.svc", 5},
		"ready, and not harmless":     {EndingHealthy, times(5, warnTide), "tide-gauge.harbour.svc", 5},
		"killed":                      {EndingStopped, times(4, warnTide), "tide-gauge.harbour.svc", 4},
		"failed":                      {EndingFailed, times(4, warnTide), "tide-gauge.harbour.svc", 4},
		"among unrelated successes":   {EndingUnready, join(times(4, warnTide), busy, paid), "tide-gauge.harbour.svc", 4},
		"another service reconnected": {EndingUnready, join(times(4, warnTide), []string{"INFO reconnected to crane-control.harbour.svc:7070"}), "tide-gauge.harbour.svc", 4},
		"per-request ids":             {EndingUnready, []string{"WARN [req 7f3a9c] cannot connect to buoy-map:8443: timed out", "WARN [req b81e02] cannot connect to buoy-map:8443: timed out", "WARN [req 0c55da] cannot connect to buoy-map:8443: timed out"}, "buoy-map:8443", 3},
		"structured": {EndingUnready, times(3, `{"level":"warn","seq":%d,"msg":"cannot connect to buoy-map:8443","reason":"connection refused"}`),
			"buoy-map:8443", 3},
		"passive wording": {EndingUnready, times(3, "WARN [Relay relayId=dock-4, zone=north] Connection to peer 2 (signal-mast/10.9.8.7:5555) could not be established."),
			"signal-mast", 3},
		"python warning": {EndingUnready, times(3, "WARNING:harbour.sync:Failed to connect to buoy-map:8443: timed out"), "buoy-map:8443", 3},
		"recovered, then failing again": {EndingUnready, join(times(4, warnTide), []string{"INFO connected to tide-gauge.harbour.svc:7070"}, times(3, warnTide)),
			"tide-gauge.harbour.svc", 7},
	} {
		t.Run(name, func(t *testing.T) {
			_, obs := ended(tc.how, tc.lines...)
			var live []investigation.Observation
			for _, o := range obs {
				if o.Detail.Failure.Disposition == investigation.DispositionNone {
					live = append(live, o)
				}
			}
			if len(live) != 1 {
				t.Fatalf("%d failures: %+v", len(live), obs)
			}
			d := live[0].Detail
			if !d.Failure.Repeated || d.Count != tc.count || d.Host != tc.host {
				t.Errorf("repeated %v count %d host %q", d.Failure.Repeated, d.Count, d.Host)
			}
			if !d.Failure.LastAt.After(live[0].EvidenceAt) {
				t.Errorf("first %v last %v", live[0].EvidenceAt, d.Failure.LastAt)
			}
			if s := diagnose(t, obs).Findings[0].Summary; !strings.Contains(s, "a repeated failure") || strings.Contains(s, "caused") {
				t.Errorf("summary %s", s)
			}
		})
	}
}

// Two services that fail side by side are two failures, however alike their
// records are.
func TestRepeatedOperationsKeepPeersApart(t *testing.T) {
	var lines []string
	for range 3 {
		lines = append(lines, "WARN cannot connect to buoy-1.harbour.svc:8443: connection refused", "WARN cannot connect to buoy-2.harbour.svc:8443: connection refused")
	}
	_, obs := ended(EndingUnready, lines...)
	if len(obs) != 2 || obs[0].Detail.Count != 3 || obs[1].Detail.Count != 3 || obs[0].Detail.Host == obs[1].Detail.Host {
		t.Fatalf("%+v", obs)
	}
	// One of them works again: the other is still failing.
	_, obs = ended(EndingUnready, append(lines, "INFO connected to buoy-1.harbour.svc:8443")...)
	r := diagnose(t, obs)
	if s := r.Findings[0].Summary; !strings.Contains(s, "buoy-2.harbour.svc") || strings.Contains(s, "buoy-1") {
		t.Errorf("summary %s", s)
	}
}

// Output that repeats, warns or counts without an operation that keeps
// failing is no failure, however the run stands.
func TestRepeatedOutputWithoutFailure(t *testing.T) {
	for name, lines := range map[string][]string{
		"health checks":         times(9, "INFO health check %d of tide-gauge.harbour.svc:7070 passed"),
		"health access log":     times(9, `10.0.0.%d - "GET /healthz HTTP/1.1" 200`),
		"zero counters":         times(9, "INFO:harbour.stats:sync %d done errors=0 failed=0 refused=0"),
		"one warning":           times(1, warnTide),
		"two warnings":          times(2, warnTide),
		"retried and connected": join(times(4, warnTide), []string{"INFO connected to tide-gauge.harbour.svc:7070 after 5 attempts"}),
		"subject restored":      join(times(4, "WARN cannot reach the pilot roster, retrying: connection refused"), []string{"INFO pilot roster restored"}),
		"goes on without it":    times(5, "WARN cannot connect to buoy-map:8443, using cached charts"),
		"drill":                 times(5, "WARN simulated outage: cannot connect to buoy-map:8443"),
		"clients turned away":   times(6, "WARN connection from 10.4.4.%d refused: client certificate missing"),
		"slow but served":       times(6, "WARN slow request to buoy-map took 90%d ms, limit is 800 ms"),
		"validation":            times(6, "WARN booking %d rejected: berth is too short"),
		"deprecation":           times(6, "WARN option berth.legacy is deprecated"),
	} {
		for _, how := range []Ending{EndingUnready, EndingHealthy, EndingStopped, EndingClean} {
			if _, obs := ended(how, lines...); len(obs) > 0 {
				if _, matched, _ := investigation.DiagnoseApplicationFailure(diagnosisCase(obs...)); matched {
					t.Errorf("%s (%s): %+v", name, how, obs)
				}
			}
		}
	}
	if _, obs := ended(EndingClean, times(5, warnTide)...); len(obs) != 0 {
		t.Errorf("a run that exited 0: %+v", obs)
	}
}

// One plain line that says what could not be done and why is a report of a
// run that is not healthy. It is shown as unmarked, and a healthy run, a
// retry or a line without a reason yields nothing.
func TestUnmarkedOperation(t *testing.T) {
	const line = "2026/12/01 10:00:09 cannot open pilot roster: dial tcp 10.6.0.2:6432: connection refused"
	for _, how := range []Ending{EndingUnready, EndingStopped} {
		_, obs := ended(how, "2026/12/01 10:00:00 harbour desk open", line, "2026/12/01 10:00:10 serving berths on :8080")
		if len(obs) != 1 || !obs[0].Detail.Failure.Unmarked || obs[0].Detail.Failure.Condition != investigation.ConditionRefused {
			t.Fatalf("%s: %+v", how, obs)
		}
	}
	// Structured output without a level states it in fields.
	for name, structured := range map[string]string{
		"json":           `{"msg":"cannot open pilot roster","err":"connection refused"}`,
		"json with port": `{"msg":"cannot connect to roster.harbour.svc:6432","error":"dial tcp 10.6.0.2:6432: connect: connection refused"}`,
		"logfmt":         `ts=2026-12-01 msg="cannot open pilot roster" err="connection refused"`,
	} {
		if _, obs := ended(EndingUnready, "harbour desk open", structured); len(obs) != 1 || obs[0].Detail.Failure.Condition != investigation.ConditionRefused {
			t.Errorf("%s: %+v", name, obs)
		}
	}
	for name, tc := range map[string]struct {
		how  Ending
		line string
	}{
		"no error":  {EndingUnready, `{"msg":"roster request done","error":null,"status":200}`},
		"info":      {EndingUnready, `{"level":"info","msg":"cannot open pilot roster","err":"connection refused"}`},
		"healthy":   {EndingHealthy, line},
		"unknown":   {EndingUnknown, line},
		"retry":     {EndingUnready, line + "; retrying in 2s"},
		"no reason": {EndingUnready, "2026/12/01 10:00:09 cannot open pilot roster"},
		"inbound":   {EndingUnready, "2026/12/01 10:00:09 cannot serve client 10.1.1.1: connection refused"},
	} {
		if _, obs := ended(tc.how, tc.line); len(obs) != 0 {
			t.Errorf("%s: %+v", name, obs)
		}
	}
}

// A warning that keeps being logged competes with a reported error: it leads
// when it outlasts the error, and else neither does.
func TestRepeatedOperationsBesideAnError(t *testing.T) {
	const parse = "2026-12-01 10:00:00 ERROR Roster - Failed to parse BerthPlan: row 9 is malformed"
	_, obs := ended(EndingUnready, append(times(6, warnTide), parse)...)
	if f := diagnose(t, obs).Findings[0]; len(obs) != 2 || f.Code != investigation.FindingFailuresUnseparated {
		t.Fatalf("%s: %+v", f.Summary, obs)
	}
	_, obs = ended(EndingUnready, append([]string{parse}, times(6, warnTide)...)...)
	if f := diagnose(t, obs).Findings[0]; f.Code != investigation.FindingApplicationFailure || f.Support[0] != obs[1].ID {
		t.Fatalf("%s: %+v", f.Summary, obs)
	}
}

// Failed operations are released like plain output: a credential in one
// never reaches the reason or a derived field.
func TestOperationPrivacy(t *testing.T) {
	const value = "Zk4-walrus-73q"
	for name, line := range map[string]string{
		"address":  "WARN cannot connect to amqp://dock:" + value + "@mast.harbour.example:5672/north: connection refused",
		"label":    "WARN cannot connect to buoy-map:8443 with password=" + value + ": connection refused",
		"sentence": "WARN cannot connect to buoy-map:8443: the password " + value + " is refused, connection refused",
		"aside":    "WARN cannot connect to buoy-map:8443: connection refused. nobody gets in without " + value + " at the gate",
		"before":   "WARN cannot board without " + value + ". cannot connect to buoy-map:8443: connection refused",
		"python":   "ERROR:harbour.sync:Failed to connect to buoy-map:8443 with token " + value + ": connection refused",
		"node":     "(node:7) UnhandledPromiseRejectionWarning: BuoyError: password " + value + " was refused",
		"peer":     "WARN cannot connect to host " + value + ":8443: connection refused password=" + value,
	} {
		for _, how := range []Ending{EndingUnready, EndingFailed, EndingHealthy, EndingStopped} {
			got, obs := ended(how, times(4, line)...)
			if s := fmt.Sprintf("%+v %+v", got.Output, obs); strings.Contains(s, "walrus") {
				t.Errorf("%s (%s) shows the value: %s", name, how, s)
			}
			if len(obs) > 0 {
				if r, matched, _ := investigation.DiagnoseApplicationFailure(diagnosisCase(obs...)); matched && strings.Contains(fmt.Sprintf("%+v", r), "walrus") {
					t.Errorf("%s (%s): the finding shows the value", name, how)
				}
			}
		}
	}
}
