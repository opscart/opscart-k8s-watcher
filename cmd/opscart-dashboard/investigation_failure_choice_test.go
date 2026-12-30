package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// crashExcerpt is what the previous, failed run of a crash-looping container
// yields before an identifier is replaced.
func crashExcerpt(t *testing.T, lines ...string) failureContext {
	t.Helper()
	now := time.Now()
	pod, events, _ := evalPod("crash", now)
	data := []byte(stamped(lines...))
	known, err := locateFailures(context.Background(), kubernetesEvidence{pod: pod, events: events},
		localLogRead{container: "app", containerID: "containerd://app-prev", data: data, collectedAt: now}, false)
	if err != nil {
		t.Fatal(err)
	}
	return failureContextExcerpt(data, known)
}

// Each form states the failure in its own layout. What general redaction
// removes from a line is not this test's concern.
func TestExcerptHoldsTheFailure(t *testing.T) {
	for _, tc := range []struct{ name, log, want, absent string }{
		{"postgres client", "Starting worker\npsql: error: connection to server at \"orders-db\", port 5432 failed: FATAL:  password authentication failed for user \"devuser\"\nexited with code 2",
			"port 5432 failed: FATAL:  password authentication failed", "Starting"},
		{"postgres server", "2026-12-29 10:00:01.120 UTC [71] LOG:  database system is ready\n2026-12-29 10:00:02.120 UTC [71] FATAL:  could not write lock file \"postmaster.pid\": No space left on device",
			"No space left on device", "is ready"},
		{"time before severity", "2026-12-29 10:00:00,120 INFO starting\n2026-12-29 10:00:01,120 ERROR could not open ledger file: permission denied", "could not open ledger file: permission denied", "INFO"},
		{"curl", "fetching config\ncurl: (7) Failed to connect to orders-api port 8080: Connection refused\nexited with code 7", "(7) Failed to connect to orders-api port 8080: Connection refused\nexited with code 7", "fetching"},
		{"redis client", "checking cache\nCould not connect to Redis at orders-redis:6379: Connection refused\nexited with code 1", "at orders-redis:6379: Connection refused", "checking"},
		{"shell", "running migration\n/bin/sh: migrate: not found\nexited with code 127", "migrate: not found\nexited with code 127", "running"},
		{"shell with line", "/entrypoint.sh: line 12: migrate: command not found", "line 12: migrate: command not found", "\x00"},
		{"java", "2026-12-29 10:00:01 ERROR startup failed\njava.lang.IllegalStateException: could not start ledger\n\tat a.B.c(B.java:10)\nCaused by: java.io.FileNotFoundException: /etc/application/config.yaml (No such file or directory)\n\tat a.B.e(B.java:30)",
			"java.lang.IllegalStateException: could not start ledger\n  at a.B.c(B.java:10)\nCaused by: java.io.FileNotFoundException: /etc/application/config.yaml (No such file or directory)\n  at a.B.e(B.java:30)", "\x00"},
		{"java type without a usual suffix", "2026-12-29 10:00:01 ERROR [main] c.e.App : startup failed\ncom.example.LedgerClosed: ledger is closed for the year\n\tat com.example.App.run(App.java:9)", "ledger is closed for the year", "\x00"},
		{"dotnet", "fail: Contoso.Orders.Worker[0]\n      Could not open the order queue\n      System.InvalidOperationException: queue is disabled\n         at Contoso.Orders.Worker.Run() in /src/Worker.cs:line 12",
			"Could not open the order queue\nSystem.InvalidOperationException: queue is disabled\n  at Contoso.Orders.Worker.Run(Worker.cs:12)", "/src/"},
		{"rust", "thread 'main' panicked at src/store.rs:88:14:\ncannot open ledger: permission denied\nnote: run with `RUST_BACKTRACE=1`", "src/store.rs:88:14:\ncannot open ledger: permission denied", "BACKTRACE"},
		{"spring report", "2026-12-29 10:00:01.000 ERROR 1 --- [main] o.s.b.d.LoggingFailureAnalysisReporter :\n\n***************************\nAPPLICATION FAILED TO START\n***************************\n\nDescription:\n\nWeb server failed to start. Port 8080 was already in use.\n\nAction:\n\nStop the other process.",
			"server failed to start. Port 8080 was already in use.", "****"},
		{"go flag", "flag provided but not defined: -enable-cache\nUsage of /bin/orders:\n  -config string\n    \tconfiguration file", "flag provided but not defined: -enable-cache", "Usage"},
		{"go flag value", "invalid value \"ten\" for flag -workers: parse error\nUsage of /bin/orders:\nexited with code 2", ": parse error\nUsage of /bin/orders:\nexited with code 2", "\x00"},
		{"rake", "rake aborted!\nNo such file or directory @ rb_sysopen - config/schedule.yml\n/app/Rakefile:4:in `<top (required)>'\n(See full trace by running task with --trace)", "No such file or directory @ rb_sysopen - config/schedule.yml", "full trace"},
		{"exit after a repeat", strings.Repeat("ERROR orders export failed: timeout\n", 3) + "exited with code 1", "ERROR orders export failed: timeout\nexited with code 1", "\x00"},
		{"npm script", "> orders@1.0.0 start\nnpm ERR! Missing script: \"serve\"\nnpm ERR! A complete log of this run can be found in:\nnpm ERR!     /root/.npm/_logs/debug.log", "Missing script: \"serve\"", "_logs"},
		{"npm code", "npm error code ENOENT\nnpm error path /app/package.json\nnpm error errno -2\nnpm error enoent Could not read package.json: no such file or directory\nnpm error enoent This is related to npm not being able to find a file.", "Could not read package.json: no such file or directory", "This is"},
		{"npm after the program", "Error: Cannot find module 'express'\n    at Module.load (node:internal:1:2)\nnpm ERR! code ELIFECYCLE\nnpm ERR! errno 1\nnpm ERR! Exit status 1", "Cannot find module 'express'", "ELIFECYCLE"},
		{"before the limits", strings.Repeat("ERROR telemetry flush failed: queue full\nERROR metrics export failed: timeout\n", 4) + "2026-12-29 10:00:01 FATAL cannot open ledger: permission denied\n" +
			strings.Repeat("ERROR telemetry flush failed: queue full\nERROR metrics export failed: timeout\n", 4) + "exited with code 1", "FATAL cannot open ledger: permission denied", "\x00"},
		{"long chain and an outcome", "java.lang.IllegalStateException: startup failed\nCaused by: example.A: first\nCaused by: example.B: second\nCaused by: example.C: third\nCaused by: java.io.IOException: disk full\nexit status 1", "Caused by: java.io.IOException: disk full\nexit status 1", "\x00"},
	} {
		got := crashExcerpt(t, strings.Split(tc.log, "\n")...)
		if !strings.Contains(got.Text, tc.want) || strings.Contains(got.Text, tc.absent) || got.OutcomeOnly || len(got.Text) > maxFailureContextBytes {
			t.Errorf("%s: outcome only %v\n%s", tc.name, got.OutcomeOnly, got.Text)
		}
	}
}

// How a process ended is no account of why.
func TestOutcomeAloneIsNamedAsSuch(t *testing.T) {
	for _, log := range []string{"starting\nexited with code 3", "npm ERR! code ELIFECYCLE\nnpm ERR! errno 1\nnpm ERR! Exit status 1"} {
		if got := crashExcerpt(t, strings.Split(log, "\n")...); !got.OutcomeOnly || got.Text == "" {
			t.Errorf("%s: %+v", log, got)
		}
	}
}

// Lines that are selected now were not before: each form hides what it hid.
func TestSelectedFormsHideCredentials(t *testing.T) {
	for _, log := range []string{
		"psql: error: connection to \"postgres://devuser:sunshine@orders-db:5432/orders\" failed: refused\nexited with code 2",
		"2026-12-29 10:00:01 FATAL cannot log in with password=sunshine\n2026-12-29 10:00:02 FATAL request /reports/sunshine failed",
		"PGPASSWORD=sunshine\npsql: error: FATAL:  password authentication failed for user \"sunshine\"",
		"curl: (6) Could not resolve host: devuser:sunshine@orders-api", "curl: (22) The requested URL https://orders-api/v1?api_key=sunshine returned error: 401",
		"redis-cli -h orders-redis -a sunshine\nCould not connect to Redis at orders-redis:6379: AUTH sunshine failed", "WRONGPASS AUTH devuser sunshine refused",
		"/entrypoint.sh: line 12: PASSWORD=sunshine: command not found", "sh: 1: --token=sunshine: not found",
		"npm ERR! code E401\nnpm ERR! 401 Unauthorized - GET https://devuser:sunshine@registry.example.test/x", "npm ERR! //registry.example.test/:_authToken=sunshine\nnpm ERR! Invalid auth token sunshine",
		"fail: Contoso.Orders.Worker[0]\n      Login failed for Password=sunshine;Server=db\n      System.Exception: sunshine was refused",
		"thread 'main' panicked at src/store.rs:88:14:\ncannot log in: token: sunshine", "ERROR startup failed\ncom.example.Refused: secret=sunshine is wrong\n\tat a.B.c(B.java:1)\nCaused by: com.example.Bad: sunshine",
		"2026-12-29 10:00:01.000 ERROR 1 --- [main] o.s.b.d.LoggingFailureAnalysisReporter :\n\nDescription:\n\nCould not bind spring.datasource.password=sunshine\n\nAction:\n\nFix it",
		"invalid value \"sunshine\" for flag -token: parse error\nUsage of /bin/orders:\nexited with code 2", "PASSWORD=sunshine\nflag provided but not defined: -sunshine",
		"rake aborted!\nlogin with password sunshine was refused\n/app/Rakefile:4:in `<main>'", "rake aborted!\nPG::ConnectionBad: postgres://devuser:sunshine@orders-db/orders refused",
		"starting\n-----BEGIN PRIVATE KEY-----\nERROR sunshine\n-----END PRIVATE KEY-----\nFATAL key was refused",
	} {
		data := []byte(stamped(strings.Split(log, "\n")...))
		now := time.Now()
		pod, _, _ := evalPod("crash", now)
		known, err := locateFailures(context.Background(), kubernetesEvidence{pod: pod}, localLogRead{container: "app", containerID: "containerd://app-prev", data: data, collectedAt: now}, false)
		if err != nil {
			t.Fatal(err)
		}
		balanced := balancedPolicy(newIdentifierMasks(), "a")
		for _, p := range []externalPolicy{testPolicy("orders-db"), balanced} {
			got := p.excerpt(p.failureContext(data, known).Text)
			if p.masks != nil {
				got = p.masks.render(p.scope, got)
			}
			if got == "" || strings.Contains(strings.ToLower(got), "sunshine") {
				t.Errorf("%s\nsent %q", log, got)
			}
		}
	}
}

// Neither of two failures that nothing separates is preferred, and what the
// budget drops first is never one of them.
func TestAmbiguousFailuresAreBothKept(t *testing.T) {
	lines := []string{"ERROR payment worker stopped: queue unavailable", "ERROR report generator stopped: template missing", "exited with code 1"}
	data := []byte(stamped(lines...))
	selection := selectFailureBlocks(data, logFailures{})
	if !selection.Ambiguous || len(selection.Blocks) != 2 {
		t.Fatalf("%+v", selection)
	}
	if got := crashExcerpt(t, lines...); !strings.Contains(got.Text, "queue unavailable") || !strings.Contains(got.Text, "template missing") {
		t.Error(got.Text)
	}
	long := strings.Repeat("while loading shard data ", 10)
	noisy := []string{"FATAL cannot open ledger: permission denied " + long}
	for _, name := range []string{"telemetry", "metrics"} {
		noisy = append(noisy, "java.lang.IllegalStateException: "+name+" flush failed "+long, "Caused by: example.A: first "+long, "Caused by: example.B: second "+long, "Caused by: java.io.IOException: "+name+" timeout "+long)
	}
	if got := crashExcerpt(t, noisy...); !strings.Contains(got.Text, "cannot open ledger") || !got.Truncated || len(got.Text) > maxFailureContextBytes+60 {
		t.Errorf("%d bytes\n%s", len(got.Text), got.Text)
	}
}

// The failure that local analysis selects comes first and is dropped last.
// What precedes it in the log says so, and the rest stays in log order.
func TestSelectedFailureOpensTheExcerpt(t *testing.T) {
	const metrics = "ERROR Failed to send metrics: Connection refused"
	pool := []string{"Traceback (most recent call last):", `  File "/srv/app.py", line 7, in <module>`, "RuntimeError: connection pool timeout after 30000ms"}
	excerpt := func(lines ...string) string { return crashExcerpt(t, lines...).Text }
	const crash = "Traceback (most recent call last):\n  File \"app.py\", line 7, in <module>\nRuntimeError: connection pool timeout after 30000ms"
	if got, want := excerpt(append(append([]string{metrics, "INFO serving"}, pool...), "exited with code 1")...), crash+"\nexited with code 1\n[earlier in the log]\n"+metrics; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := excerpt(pool...); got != crash {
		t.Errorf("alone it is marked:\n%s", got)
	}
	// Nothing separates these, so neither is moved.
	if got := excerpt("ERROR payment worker stopped: queue unavailable", "ERROR report generator stopped: template missing", "exited with code 1"); strings.Contains(got, movedMarker) ||
		strings.Index(got, "queue unavailable") > strings.Index(got, "template missing") {
		t.Errorf("ambiguous failures are out of order:\n%s", got)
	}
	long := strings.Repeat("while loading shard data ", 14)
	noisy := []string{metrics + " " + long, "ERROR Failed to load feature flags from flags-api:8080: connection reset " + long,
		"kennel.StartException: cannot start " + long, "\tat kennel.App.main(App.java:5)", "Caused by: java.net.SocketException: " + long, "\tat kennel.Net.open(Net.java:9)"}
	noisy = append(noisy, "Traceback (most recent call last):", `  File "/srv/app.py", line 7, in <module>`, "RuntimeError: connection pool timeout after 30000ms "+long)
	got := crashExcerpt(t, noisy...)
	if !strings.HasPrefix(got.Text, "Traceback") || !strings.Contains(got.Text, "RuntimeError: connection pool timeout") || !got.Truncated || len(got.Text) > maxFailureContextBytes+60 {
		t.Errorf("%d bytes\n%s", len(got.Text), got.Text)
	}
}
