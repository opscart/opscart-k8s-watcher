package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Loggers and runtimes that mark a failure in a layout of their own are
// read in a running container, where no exit says that something failed, and
// ordinary records after the failure do not hide it.
func TestFailureHeaders(t *testing.T) {
	after := []string{"INFO:kennel.web:GET /kennels 200", "INFO:kennel.web:GET /kennels 200"}
	for name, tc := range map[string]struct {
		lines []string
		want  want
	}{
		"python logging": {[]string{"INFO:kennel:opening", "ERROR:kennel.feed:Failed to load FeedPlan: connection refused"},
			want{operation: "load_FeedPlan", condition: investigation.ConditionRefused, kind: investigation.KindErrorRecord}},
		"python logging with a trace": {[]string{"ERROR:kennel.feed:feeding round skipped", "Traceback (most recent call last):",
			`  File "/srv/kennel/feed.py", line 31, in round`, "kennel.errors.BowlMissingError: bowl 4 is not on the shelf"},
			want{exception: "kennel.errors.BowlMissingError", file: "feed.py", line: 31}},
		"node rejection": {[]string{"kennel listening on 8080",
			"(node:18) UnhandledPromiseRejectionWarning: BowlRegistryError: getaddrinfo ENOTFOUND bowls.kennel.svc",
			"(node:18) UnhandledPromiseRejectionWarning: Unhandled promise rejection. This error originated either by throwing inside of an async function without a catch block"},
			want{exception: "BowlRegistryError", host: "bowls.kennel.svc", code: "ENOTFOUND", uncaught: true, count: 1}},
		"node rejection without an error": {[]string{"(node:18) UnhandledPromiseRejectionWarning: bowl registry is unavailable"},
			want{condition: investigation.ConditionUnavailable, uncaught: true, format: investigation.FormatNode}},
		"exception alone after an info record": {[]string{"INFO:     Waiting for the kennel to open.",
			"bowlstore.BowlStoreError: could not open shelf 7: permission denied"},
			want{exception: "bowlstore.BowlStoreError", condition: investigation.ConditionDenied}},
		"package name with a digit": {[]string{"INFO opening", "bowl9store.ShelfError: shelf 7 is not mounted"},
			want{exception: "ShelfError"}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, how := range []Ending{EndingUnready, EndingStopped, EndingHealthy} {
				_, obs := ended(how, append(tc.lines, after...)...)
				if len(obs) != 1 {
					t.Fatalf("%s: %d failures: %+v", how, len(obs), obs)
				}
				tc.want.check(t, obs[0])
				diagnose(t, obs)
			}
		})
	}
}

// The same layouts below error level, and exceptions a record prints as its
// own detail, report nothing.
func TestFailureHeadersWithoutFailure(t *testing.T) {
	for name, lines := range map[string][]string{
		"python info":            {"INFO:kennel.stats:round done errors=0 failed=0", "DEBUG:kennel:BowlError: handler registered"},
		"python warning":         {"WARNING:kennel.feed:Failed to load FeedPlan: connection refused"},
		"node deprecation":       {"(node:18) [DEP0040] DeprecationWarning: The bowl module is deprecated."},
		"traced info exception":  {"INFO retrying after a transient error", "kennel.net.SlowBowlException: Read timed out", "\tat kennel.net.Bowl.read(Bowl.java:10)"},
		"caused info exception":  {"INFO retrying after a transient error", "kennel.net.SlowBowlException: Read timed out", "Caused by: java.io.IOException: reset"},
		"announced by an info":   {"INFO last attempt ended with:", "kennel.net.SlowBowlException: Read timed out"},
		"dotnet handled warning": {"warn: Kennel.Filter[0]", "      Handled exception, returning 400 to client", "      System.ArgumentException: Bowl must be round"},
	} {
		if _, obs := ended(EndingHealthy, lines...); len(obs) > 0 {
			if _, matched, _ := investigation.DiagnoseApplicationFailure(diagnosisCase(obs...)); matched {
				t.Errorf("%s: %+v", name, obs)
			}
		}
	}
}

// The labelled lines a client prints under an exception give its code and
// stay out of its message. A code alone names no role or permission.
func TestExceptionDetailLines(t *testing.T) {
	lines := []string{"2026-12-01 10:00:00 ERROR Vet record upload failed",
		"Clinic.Storage.RequestFailedException: This request is not authorized to perform this operation.",
		"RequestId:5d1", "Time:2026-12-01T10:00:00Z", "Status: 403 (Forbidden)", "ErrorCode: ShelfPermissionMismatch", "",
		"INFO next upload in 30 s"}
	got := failures(t, lines...)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	want{exception: "Clinic.Storage.RequestFailedException", code: "ShelfPermissionMismatch", condition: investigation.ConditionDenied}.check(t, got[0])
	if text := got[0].Detail.Failure.Reported.Text; strings.Contains(text, "RequestId") || strings.Contains(text, "Status") {
		t.Errorf("details joined the reason: %s", text)
	}
	r := diagnose(t, got)
	for _, claim := range []string{"role", "assign", "grant"} {
		if s := r.Findings[0].Summary + r.Recommendations[0].Summary; strings.Contains(strings.ToLower(s), claim) {
			t.Errorf("the code became a claim about a %s: %s", claim, s)
		}
	}
	// The next record's code is its own.
	got = failures(t, "ERROR shelf audit failed", "clinic.AuditError: shelf 3 is missing", "ERROR label print failed", "clinic.PrinterError: tray is empty", "ErrorCode: TrayEmpty")
	if len(got) != 2 || got[0].Detail.Reason != "" || got[1].Detail.Reason != "TrayEmpty" {
		t.Fatalf("%+v", got)
	}
}

// Frames printed before the exception belong to another writer.
func TestStrayFramesGiveNoLocation(t *testing.T) {
	got := failures(t, "2026-12-01 10:00:00.000 ERROR [desk-1] c.e.Desk : Desk could not open",
		"\tat com.example.vet.Queue.next(Queue.java:12)",
		"com.example.desk.DeskLockedException: desk is locked by the night shift",
		"\tat com.example.vet.Queue.poll(Queue.java:44)")
	if len(got) != 1 || got[0].Detail.Exception != "com.example.desk.DeskLockedException" || got[0].Detail.File != "" {
		t.Fatalf("%+v", got)
	}
}

// A failure on lines of its own below an informational record is that
// record's detail only when its runtime's loggers could have printed it so.
func TestFailureBelowInformationalRecord(t *testing.T) {
	const refused = "Error: connect ECONNREFUSED 10.96.0.30:6379"
	node := []string{"    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1638:16) {", "  errno: -111,", "  code: 'ECONNREFUSED',", "  port: 6379", "}"}
	java := []string{"kennel.net.SlowBowlException: Read timed out", "\tat kennel.net.Bowl.read(Bowl.java:10)"}
	typeError := []string{"TypeError: Cannot read properties of undefined (reading 'port')", "    at start (/app/server.js:12:9)"}
	under := func(header string, lines ...string) []string { return append([]string{header}, lines...) }
	for name, tc := range map[string]struct {
		lines []string
		want  string // the exception, or "none"
	}{
		"node":            {under("INFO api starting", append([]string{refused}, node...)...), "Error"},
		"node, bracketed": {under("[INFO] api listening on 3000", append([]string{refused}, node...)...), "Error"},
		"node, timed":     {under("2026-12-20T10:00:00.000Z INFO api listening", typeError...), "TypeError"},
		"node, every line timed": {[]string{"2026-12-20T10:00:00.000Z INFO api listening", "2026-12-20T10:00:01.000Z " + refused,
			"2026-12-20T10:00:01.000Z     at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1638:16)"}, "Error"},
		"node with a cause": {under("INFO api starting", "Error: Failed to load configuration /etc/app/config.json", "    at load (/app/config.js:12:9) {",
			"  [cause]: Error: ENOENT: no such file or directory, open '/etc/app/config.json'", "      at open (node:fs:60:1)", "}"), "Error"},
		"node goes on": {append(under("INFO api starting", typeError...), "INFO serving"), "TypeError"},
		"python":       {under("INFO api starting", "Traceback (most recent call last):", `  File "/app/m.py", line 3, in <module>`, "KeyError: 'API_URL'"), "KeyError"},
		"java":         {under("INFO api starting", `Exception in thread "main" java.lang.IllegalStateException: API_URL is not set`, "\tat kennel.App.main(App.java:5)"), "java.lang.IllegalStateException"},
		"dotnet": {under("info: Kennel.App[0]", "      Starting", "Unhandled exception. System.IO.FileNotFoundException: Could not find file '/etc/app/a.json'.",
			"   at Kennel.App.Main() in /src/App.cs:line 5"), "System.IO.FileNotFoundException"},
		"ruby": {under("INFO api starting", "/app/boot.rb:3:in `fetch': key not found: \"API_URL\" (KeyError)", "\tfrom /app/boot.rb:3:in `<main>'"), "KeyError"},
		"php":  {under("INFO api starting", "PHP Fatal error:  Uncaught RuntimeException: API_URL is not set in /app/a.php:3", "Stack trace:", "#0 {main}"), "RuntimeException"},
		"go":   {under("INFO api starting", "panic: dial tcp 10.0.0.1:5432: connect: connection refused", "", "goroutine 1 [running]:", "main.main()"), ""},

		"java logged with it":          {append(under("INFO cache is cold", java...), "INFO serving"), "none"},
		"node, record tells of it":     {append(under("INFO retrying after error", append([]string{refused}, node...)...), "INFO serving"), "none"},
		"node, announced":              {append(under("INFO last result:", typeError...), "INFO serving"), "none"},
		"node, inline":                 {append(under("INFO cache is cold "+typeError[0], typeError[1]), "INFO serving"), "none"},
		"node, structured":             {[]string{`{"level":"info","msg":"cache is cold","err":"TypeError: x"}`, "INFO serving"}, "none"},
		"words of an ordinary record":  {[]string{"INFO error handler registered", "INFO 0 failed, 3 passed", "INFO failed over to replica 2", "INFO last error: none"}, "none"},
		"lines of an ordinary record":  {[]string{"INFO routes:", "  Error: page /error", "  GET /failed", "INFO serving"}, "none"},
		"node reconnected afterwards":  {append(under("INFO api starting", append([]string{"ERROR Failed to connect to redis-0:6379: connection refused"}, "INFO Reconnected to redis-0:6379 successfully")...), "INFO serving"), "none"},
		"warning keeps its own detail": {under("WARN api slow", typeError...), "TypeError"},
	} {
		t.Run(name, func(t *testing.T) {
			_, obs := ended(EndingStopped, tc.lines...)
			shown := obs[:0:0]
			for _, o := range obs {
				if o.Detail.Failure.Recovery != investigation.RecoveryRecovered {
					shown = append(shown, o)
				}
			}
			if tc.want == "none" {
				if len(shown) != 0 {
					t.Fatalf("reported %+v", shown)
				}
				return
			}
			if len(shown) != 1 || shown[0].Detail.Exception != tc.want {
				t.Fatalf("want one %q, got %+v", tc.want, shown)
			}
		})
	}
}
