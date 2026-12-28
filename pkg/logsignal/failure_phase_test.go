package logsignal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// runtimeTraffic is a long-running application's ordinary records, enough
// to push its startup records out of a 200-line read.
func runtimeTraffic(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("2026-12-21 10:%02d:%02d.000  INFO 1 --- [nio-8080-exec-%d] c.e.orders.Api : GET /v1/orders/%d 200 12ms",
			i/60%60, i%60, i%9+1, i))
	}
	return out
}

// poolFailure is a component initialization failure, which a running
// application reports as readily as a starting one.
var poolFailure = []string{
	"2026-12-21 11:00:00.000 ERROR 1 --- [   scheduling-1] c.e.orders.db.Pools : Failed to initialize connection pool",
	"com.example.orders.db.PoolCreationException: Failed to initialize connection pool",
	"\tat com.example.orders.db.Pools.create(Pools.java:64)",
	"Caused by: java.net.ConnectException: Connection refused",
	"\tat java.base/sun.nio.ch.Net.connect0(Native Method)",
}

// The phase is startup only on positive evidence that Kubernetes agrees with;
// initializing something is not starting the application, and seeing no work is
// not evidence.
func TestFailurePhaseEvidence(t *testing.T) {
	starting := "2026-12-21 09:59:00.000  INFO 1 --- [           main] c.e.orders.OrdersApplication : Starting OrdersApplication v3.1.0 using Java 17.0.9 with PID 1"
	started := "2026-12-21 09:59:04.000  INFO 1 --- [           main] c.e.orders.OrdersApplication : Started OrdersApplication in 4.2 seconds (process running for 4.9)"
	runFailed := "2026-12-21 09:59:03.000 ERROR 1 --- [           main] o.s.boot.SpringApplication : Application run failed"
	cases := []struct {
		name    string
		lines   []string
		status  StartupState // what Kubernetes reports of this run
		phase   investigation.FailurePhase
		startup bool // the summary says "startup failure"
	}{
		{"startup record outside the 200-line read", append(runtimeTraffic(195), poolFailure...), StartupUnknown, investigation.PhaseRunning, false},
		{"start shown, and Kubernetes agrees", append([]string{starting}, poolFailure...), StartupIncomplete, investigation.PhaseStartup, true},
		{"start shown, and Kubernetes does not say", append([]string{starting}, poolFailure...), StartupUnknown, investigation.PhaseUnknown, false},
		{"start shown, and Kubernetes disagrees", append([]string{starting}, poolFailure...), StartupComplete, investigation.PhaseUnknown, false},
		{"start and work shown, completion not", append(append([]string{starting}, runtimeTraffic(3)...), poolFailure...), StartupIncomplete, investigation.PhaseRunning, false},
		{"no start shown, startup incomplete", poolFailure, StartupIncomplete, investigation.PhaseUnknown, false},
		{"start and completion shown", append([]string{starting, started}, append(runtimeTraffic(3), poolFailure...)...), StartupUnknown, investigation.PhaseRunning, false},
		{"the report says the run failed", append(append(runtimeTraffic(10), runFailed), poolFailure[1:]...), StartupUnknown, investigation.PhaseStartup, true},
		{"the report says so, and Kubernetes disagrees", append([]string{runFailed}, poolFailure[1:]...), StartupComplete, investigation.PhaseUnknown, false},
		{"python, no start shown", []string{
			"Traceback (most recent call last):",
			`  File "/srv/worker/pool.py", line 40, in refill`,
			"worker.db.PoolInitError: failed to initialize connection pool: timed out"}, StartupUnknown, "", false},
		{"node listening, then a failure", []string{
			"Starting server",
			"Server listening on port 8080",
			"Error: Failed to initialize connection pool",
			"    at Pool.init (/app/src/pool.js:12:9)"}, StartupUnknown, investigation.PhaseRunning, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.lines) > 200 {
				t.Fatalf("%d lines", len(tc.lines))
			}
			r := read("app", investigation.RecencyPrevious)
			r.Startup = tc.status
			got := observe(r, tc.lines...).Observations
			if len(got) != 1 {
				t.Fatalf("%d failures: %+v", len(got), got)
			}
			if p := got[0].Detail.Failure.Phase; p != tc.phase {
				t.Errorf("phase %q, want %q", p, tc.phase)
			}
			s := diagnose(t, got).Findings[0].Summary
			if strings.Contains(s, "startup failure") != tc.startup {
				t.Errorf("summary %s", s)
			}
			if !strings.Contains(s, "while initializing connection pool") && !strings.Contains(s, "run failed") {
				t.Errorf("summary loses the operation: %s", s)
			}
		})
	}
}

// Terminal needs a record that says so of the application. That a failure is
// reported during startup, or that a server beside it did not start, is not one.
func TestTerminalIsStated(t *testing.T) {
	for line, want := range map[string]bool{
		"ERROR Application failed to start: price list is missing":                         true,
		"ERROR Failed to start server: port 8080 already in use":                           true,
		"FATAL price list is missing, aborting":                                            true,
		"Exception in thread \"main\" java.lang.IllegalStateException: price list missing": true,
		"ERROR Failed to start metrics-server: port 9100 already in use":                   false,
		"ERROR Error during startup: Failed to connect to a.b.svc:5432: refused":           false,
		"ERROR Failed to connect to a.b.svc:5432: connection refused":                      false,
	} {
		if got := examineAll(t, true, []string{"INFO Starting OrderService", line}); len(got) != 1 || got[0].Terminal != want || got[0].Closing {
			t.Errorf("%s: %+v, want terminal %v", line, got, want)
		}
	}
}
