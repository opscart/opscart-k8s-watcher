package logsignal

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// failures returns the application failure observations of a stamped log.
func failures(t *testing.T, records ...string) []investigation.Observation {
	t.Helper()
	got := observe(read("app", investigation.RecencyPrevious), records...)
	var out []investigation.Observation
	for _, o := range got.Observations {
		if o.Code == investigation.CodeApplicationFailure {
			out = append(out, o)
		}
	}
	return out
}

// diagnose runs the application failure rule on observations.
func diagnose(t *testing.T, obs []investigation.Observation) investigation.Result {
	t.Helper()
	r, matched, err := investigation.DiagnoseApplicationFailure(diagnosisCase(obs...))
	if err != nil || !matched {
		t.Fatalf("matched %v err %v", matched, err)
	}
	return r
}

// want is the part of a failure observation a case checks; empty fields
// are not checked.
type want struct {
	exception, outer, file, operation, code, host, entity, subject string
	line, chain, count                                             int
	format                                                         investigation.FailureFormat
	kind                                                           investigation.FailureKind
	condition                                                      investigation.Condition
	phase                                                          investigation.FailurePhase
	uncaught                                                       bool
}

func (w want) check(t *testing.T, o investigation.Observation) {
	t.Helper()
	d, f := o.Detail, o.Detail.Failure
	for _, c := range []struct{ name, got, want string }{
		{"exception", d.Exception, w.exception}, {"outer", f.Outer, w.outer}, {"file", d.File, w.file},
		{"operation", d.Operation, w.operation}, {"code", d.Reason, w.code}, {"host", d.Host, w.host},
		{"entity", f.Entity, w.entity}, {"subject", f.Subject, w.subject},
		{"format", string(f.Format), string(w.format)}, {"kind", string(f.Kind), string(w.kind)},
		{"condition", string(f.Condition), string(w.condition)}, {"phase", string(f.Phase), string(w.phase)},
	} {
		if c.want != "" && c.got != c.want {
			t.Errorf("%s %q, want %q", c.name, c.got, c.want)
		}
	}
	for _, c := range []struct {
		name      string
		got, want int
	}{{"line", d.Line, w.line}, {"chain", f.Chain, w.chain}, {"count", d.Count, w.count}} {
		if c.want != 0 && c.got != c.want {
			t.Errorf("%s %d, want %d", c.name, c.got, c.want)
		}
	}
	if w.uncaught && !f.Uncaught {
		t.Error("not reported as unhandled")
	}
}

// Each supported runtime and log format yields one structured failure,
// read by its shape.
func TestFailureFormats(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  want
	}{
		{"jvm uncaught with cause", []string{
			`Exception in thread "main" java.lang.IllegalStateException: Failed to load ReportCatalog`,
			"\tat com.example.report.Loader.load(Loader.java:88)",
			"Caused by: java.io.FileNotFoundException: /data/catalog.json (No such file or directory)",
			"\tat java.base/java.io.FileInputStream.open0(Native Method)",
			"\tat com.example.report.Loader.open(Loader.java:120)",
			"\t... 3 more"},
			want{exception: "java.io.FileNotFoundException", outer: "java.lang.IllegalStateException", chain: 2,
				format: investigation.FormatJVM, condition: investigation.ConditionNotFound, subject: "file",
				operation: "load_ReportCatalog", file: "Loader.java", line: 120, uncaught: true}},
		{"jvm suppressed stays out of the chain", []string{
			"java.lang.RuntimeException: Unable to open LedgerStore",
			"\tat com.example.Ledger.open(Ledger.java:10)",
			"\tSuppressed: java.lang.IllegalArgumentException: cleanup failed",
			"\t\tat com.example.Ledger.close(Ledger.java:30)"},
			want{exception: "java.lang.RuntimeException", chain: 1, operation: "open_LedgerStore", file: "Ledger.java", line: 10}},
		{"python chained traceback", []string{
			"Traceback (most recent call last):",
			`  File "/srv/app/settings.py", line 41, in load`,
			`    value = os.environ["REQUIRED_SETTING"]`,
			"KeyError: 'REQUIRED_SETTING'",
			"",
			"The above exception was the direct cause of the following exception:",
			"",
			"Traceback (most recent call last):",
			`  File "/srv/app/main.py", line 9, in <module>`,
			"    settings = load()",
			"RuntimeError: failed to load settings"},
			want{exception: "KeyError", outer: "RuntimeError", chain: 2, format: investigation.FormatPython,
				file: "settings.py", line: 41, operation: "load_settings", uncaught: true}},
		{"python during handling", []string{
			"Traceback (most recent call last):",
			`  File "/srv/app/db.py", line 12, in connect`,
			"ConnectionRefusedError: [Errno 111] Connection refused",
			"During handling of the above exception, another exception occurred:",
			"Traceback (most recent call last):",
			`  File "/srv/app/main.py", line 3, in <module>`,
			"app.errors.StartupAborted: could not start worker"},
			want{exception: "app.errors.StartupAborted", chain: 2, operation: "start_worker", file: "main.py", line: 3, uncaught: true}},
		{"python first exception without a reason", []string{
			"Traceback (most recent call last):",
			`  File "/srv/ferry/slots.py", line 8, in take`,
			"ferry.slots.NoSlot",
			"During handling of the above exception, another exception occurred:",
			"Traceback (most recent call last):",
			`  File "/srv/ferry/main.py", line 50, in <module>`,
			"    board()",
			`  File "/srv/ferry/slots.py", line 11, in take`,
			"ferry.errors.BoardingClosed: deck 3 is full until noon"},
			want{exception: "ferry.errors.BoardingClosed", chain: 2, file: "slots.py", line: 11, uncaught: true}},
		{"python package name with a digit", []string{
			"Traceback (most recent call last):",
			`  File "/srv/ferry/db.py", line 5, in open`,
			"ferry3db.TideError: tide table is locked"},
			want{exception: "TideError", file: "db.py", line: 5, uncaught: true}},
		{"dotnet aggregate with inner exceptions", []string{
			"Unhandled exception. System.AggregateException: One or more errors occurred. (Queue binding failed)",
			" ---> System.InvalidOperationException: Queue binding failed",
			" ---> Example.Messaging.BindingNotFoundException: The binding could not be found.",
			"   at Example.Messaging.Binder.Bind() in /src/Example.Messaging/Binder.cs:line 57",
			"   --- End of inner exception stack trace ---",
			"   at Example.Worker.Program.Main(String[] args) in /src/Example.Worker/Program.cs:line 12",
			"   --- End of inner exception stack trace ---"},
			want{exception: "Example.Messaging.BindingNotFoundException", outer: "System.AggregateException", chain: 3,
				format: investigation.FormatDotNet, condition: investigation.ConditionNotFound, subject: "binding",
				file: "Binder.cs", line: 57, uncaught: true}},
		{"go panic", []string{
			"panic: load config: open /etc/app/config.yaml: no such file or directory",
			"",
			"goroutine 1 [running]:",
			"main.mustLoad(...)",
			"\t/src/cmd/app/main.go:21 +0x1d",
			"main.main()",
			"\t/src/cmd/app/main.go:9 +0x25"},
			want{kind: investigation.KindPanic, format: investigation.FormatGo, operation: "load_config",
				condition: investigation.ConditionNotFound, file: "main.go", line: 21, uncaught: true}},
		{"go runtime error skips runtime frames", []string{
			"panic: runtime error: invalid memory address or nil pointer dereference",
			"[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x47b0b2]",
			"",
			"goroutine 1 [running]:",
			"panic({0x4a8f20?, 0x5d1e40?})",
			"\t/usr/local/go/src/runtime/panic.go:770 +0x132",
			"main.handler(0x0)",
			"\t/src/app/handler.go:33 +0x12"},
			want{exception: "runtime.Error", kind: investigation.KindPanic, condition: investigation.ConditionNullValue,
				file: "handler.go", line: 33}},
		{"go fatal error", []string{"fatal error: all goroutines are asleep - deadlock!", "", "goroutine 1 [chan receive]:",
			"main.main()", "\t/src/main.go:5 +0x2d"},
			want{kind: investigation.KindFatal, format: investigation.FormatGo, file: "main.go", line: 5}},
		{"node uncaught error", []string{
			"/app/server.js:10",
			"    throw new Error('boom');",
			"    ^",
			"",
			"Error: Failed to initialize SessionCache",
			"    at Object.<anonymous> (/app/server.js:10:9)",
			"    at Module._compile (node:internal/modules/cjs/loader:1256:14)",
			"",
			"Node.js v18.19.0"},
			want{exception: "Error", format: investigation.FormatNode, operation: "initialize_SessionCache",
				file: "server.js", line: 10, uncaught: true}},
		{"node error code property", []string{
			"Error: connect ECONNREFUSED 10.0.0.7:5432",
			"    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16) {",
			"  errno: -111,",
			"  code: 'ECONNREFUSED',",
			"  syscall: 'connect'",
			"}"},
			want{exception: "Error", code: "ECONNREFUSED", format: investigation.FormatNode, condition: investigation.ConditionRefused}},
		{"node unhandled rejection", []string{
			"node:internal/process/promises:288",
			"            triggerUncaughtException(err, true /* fromPromise */);",
			"            ^",
			"",
			`[UnhandledPromiseRejection: This error originated either by throwing inside of an async function without a catch block. The promise rejected with the reason "lookup failed".] {`,
			"  code: 'ERR_UNHANDLED_REJECTION'",
			"}"},
			want{exception: "UnhandledPromiseRejection", code: "ERR_UNHANDLED_REJECTION", uncaught: true}},
		{"json nested error", []string{
			`{"level":"error","msg":"failed to start consumer","error":{"type":"com.example.QueueMissingException","message":"queue 'orders' is missing","code":"QUEUE_MISSING"}}`},
			want{exception: "com.example.QueueMissingException", format: investigation.FormatStructured,
				condition: investigation.ConditionMissing, subject: "queue", operation: "start_consumer", code: "QUEUE_MISSING"}},
		{"json embedded stack trace", []string{
			`{"@timestamp":"2026-12-20T11:58:30Z","level":"ERROR","message":"Application run failed","stack_trace":"com.example.LedgerSealedException: ledger is sealed\n\tat com.example.Ledger.write(Ledger.java:77)"}`},
			want{exception: "com.example.LedgerSealedException", format: investigation.FormatJVM, file: "Ledger.java", line: 77}},
		{"logfmt error field", []string{
			`time=2026-12-20T11:58:30Z level=error msg="failed to connect to store" err="dial tcp 10.0.0.9:5432: connect: connection refused"`},
			want{kind: investigation.KindErrorRecord, format: investigation.FormatStructured, operation: "connect",
				condition: investigation.ConditionRefused}},
		{"plain error record", []string{"2026-12-20 11:58:30,123 ERROR [worker-3] Unable to load PricingTable: table is unavailable"},
			want{kind: investigation.KindErrorRecord, operation: "load_PricingTable", condition: investigation.ConditionUnavailable}},
		{"spring one-line chain", []string{
			springPrefix(springLayout{pad: " "}, 0, "ERROR", "s.c.a.Context") +
				"Refresh failed: org.example.alpha.AException: Failed to start bean 'x'; nested exception is org.example.beta.QuotaExhaustedException: storage quota exhausted"},
			want{exception: "org.example.beta.QuotaExhaustedException", outer: "org.example.alpha.AException", chain: 2,
				format: investigation.FormatJVM, condition: investigation.ConditionExhausted, subject: "quota", operation: "start_bean"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failures(t, tc.lines...)
			if len(got) != 1 {
				t.Fatalf("%d failures: %+v", len(got), got)
			}
			tc.want.check(t, got[0])
			diagnose(t, got)
		})
	}
}

// The primary acceptance case: a 200-line Spring Boot startup that fails
// on a missing messaging entity, in the split and the production one-line
// layout, with whitespace and time variations.
func TestFailureSpringStartup(t *testing.T) {
	for i, l := range variants() {
		t.Run(fmt.Sprintf("layout %d one-line %v", i, l.oneLine), func(t *testing.T) {
			lines := springStartup(serviceBusRoot, l)
			starting := read("app", investigation.RecencyPrevious)
			starting.Startup = StartupIncomplete
			got := observe(starting, lines...)
			if got.Lines != 200 {
				t.Fatalf("lines %d", got.Lines)
			}
			var obs []investigation.Observation
			for _, o := range got.Observations {
				obs = append(obs, o)
			}
			if len(obs) != 2 {
				t.Fatalf("observations %+v", obs)
			}
			want{exception: serviceBusRoot.typ, outer: "org.springframework.context.ApplicationContextException", chain: 3,
				format: investigation.FormatJVM, phase: investigation.PhaseStartup, condition: investigation.ConditionNotFound,
				subject: "messaging_entity", operation: "initialize_EntityClient", host: "example.servicebus.windows.net",
				entity: "/orders/subscriptions/order-consumer", count: 2}.check(t, obs[0])
			if obs[0].Detail.Failure.Warning {
				t.Error("the run failure was logged as an error, yet the merged failure is a warning")
			}
			want{exception: "org.springframework.beans.factory.BeanCreationNotAllowedException",
				phase: investigation.PhaseShutdown}.check(t, obs[1])
			r := diagnose(t, obs)
			f := r.Findings[0]
			if len(r.Findings) != 1 || f.Support[0] != obs[0].ID {
				t.Fatalf("findings %+v", r.Findings)
			}
			for _, s := range []string{"application startup failure", "initializing EntityClient",
				"MessagingEntityNotFoundException", "messaging entity could not be found"} {
				if !strings.Contains(f.Summary, s) {
					t.Errorf("summary lacks %q: %s", s, f.Summary)
				}
			}
			for _, s := range []string{"deleted", "OOM", "memory", "137", "probe", "caused", "BeanCreationNotAllowed", "executor"} {
				if strings.Contains(f.Summary+r.Recommendations[0].Summary, s) {
					t.Errorf("result claims %q: %s / %s", s, f.Summary, r.Recommendations[0].Summary)
				}
			}
			if r.Recommendations[0].Kind != investigation.ActionNextCheck || r.Outcome != investigation.OutcomePartial {
				t.Fatalf("result %+v", r)
			}
		})
	}
}

// Unknown exceptions are read exactly like familiar ones: standalone,
// chained, and substituted for the root of the Spring fixture.
func TestFailureUnseenExceptions(t *testing.T) {
	starting := read("app", investigation.RecencyPrevious)
	starting.Startup = StartupIncomplete
	for _, u := range unseenRoots {
		t.Run(u.root.typ, func(t *testing.T) {
			standalone := failures(t, "ERROR "+u.root.typ+": "+u.root.msg)
			chained := failures(t, "java.lang.IllegalStateException: Failed to start PipelineHost",
				"\tat com.example.Host.start(Host.java:5)", "Caused by: "+u.root.typ+": "+u.root.msg,
				"\tat com.example.Stage.run(Stage.java:9)")
			bare := failures(t, u.root.typ+": "+u.root.msg)
			for name, got := range map[string][]investigation.Observation{"standalone": standalone, "chained": chained, "bare": bare} {
				if name == "bare" && len(got) == 0 && u.condition == "" && !strings.Contains(u.root.typ, ".") {
					continue // an unqualified, frameless type whose message states no failure is not read
				}
				if len(got) != 1 {
					t.Fatalf("%s: %d failures", name, len(got))
				}
				want{exception: u.root.typ, condition: investigation.Condition(u.condition), subject: u.subject}.check(t, got[0])
				if s := diagnose(t, got).Findings[0].Summary; !strings.Contains(s, simpleName(u.root.typ)) {
					t.Errorf("%s summary %s", name, s)
				}
			}
			for i, l := range variants() {
				obs := observe(starting, springStartup(u.root, l)...).Observations
				if len(obs) == 0 {
					t.Fatalf("layout %d: no failure", i)
				}
				op := operation(u.root.msg) // the root's own statement is nearest
				if op == "" {
					op = "initialize_EntityClient"
				}
				want{exception: u.root.typ, phase: investigation.PhaseStartup, count: 2, chain: 3, operation: op}.check(t, obs[0])
				if r := diagnose(t, obs); r.Findings[0].Support[0] != obs[0].ID {
					t.Fatalf("layout %d: primary %v", i, r.Findings[0].Support)
				}
			}
		})
	}
}

// The trace-lab acceptance case: the traceback is read, and neither its
// source line nor the credential planted in it reaches any field. The
// exception's own message is the reported reason and stands nowhere else.
func TestFailureTraceLab(t *testing.T) {
	got := failures(t, "Traceback (most recent call last):",
		`  File "/tmp/check.py", line 3, in <module>`,
		`    result = prefix + required_value  # password=TEST-SENTINEL`+sentinel,
		`TypeError: can only concatenate str (not "NoneType") to str`)
	if len(got) != 1 {
		t.Fatalf("%d failures", len(got))
	}
	want{exception: "TypeError", file: "check.py", line: 3, format: investigation.FormatPython,
		condition: investigation.ConditionNullValue, uncaught: true}.check(t, got[0])
	if reason := got[0].Detail.Failure.Reported; reason != (investigation.ReportedReason{State: investigation.ReasonStated,
		Text: `can only concatenate str (not "NoneType") to str`}) {
		t.Errorf("reported reason %+v", reason)
	}
	r := diagnose(t, got)
	for _, s := range []string{"TEST-SENTINEL", sentinel, "password", "required_value", "/tmp/"} {
		if strings.Contains(fmt.Sprintf("%+v", r), s) {
			t.Errorf("result carries %q", s)
		}
	}
	for i := range r.Evidence {
		r.Evidence[i].Detail.Failure.Reported = investigation.ReportedReason{}
	}
	text := fmt.Sprintf("%+v", r)
	for _, s := range []string{"TEST-SENTINEL", sentinel, "password", "required_value", "/tmp/", "concatenate"} {
		if strings.Contains(text, s) {
			t.Errorf("result carries %q", s)
		}
	}
	if s := r.Findings[0].Summary; !strings.Contains(s, "TypeError at check.py line 3") || !strings.Contains(s, "None value") {
		t.Errorf("summary %s", s)
	}
}

// Ranking is structural: a later failure while stopping, a later failure
// that repeats more often, and the last error are not preferred over the
// failure the application reported first.
func TestFailurePrioritization(t *testing.T) {
	startup := []string{
		"ERROR Unable to initialize LedgerClient: ledger endpoint unavailable",
		"INFO Shutting down worker pool",
		"ERROR java.lang.IllegalStateException: pool is closed while stopping",
	}
	for i := 0; i < 5; i++ {
		startup = append(startup, "ERROR java.lang.IllegalStateException: pool is closed while stopping")
	}
	obs := failures(t, startup...)
	if len(obs) != 2 || obs[1].Detail.Count != 6 || obs[1].Detail.Failure.Phase != investigation.PhaseShutdown {
		t.Fatalf("failures %+v", obs)
	}
	r := diagnose(t, obs)
	if r.Findings[0].Support[0] != obs[0].ID || !strings.Contains(r.Findings[0].Summary, "1 later failure reported while the application was stopping") {
		t.Fatalf("finding %+v", r.Findings[0])
	}

	// Two independent runtime failures that nothing separates: neither leads,
	// both are named, and the uncertainty is a limit.
	obs = failures(t, "INFO Started DemoApplication in 3.2 seconds (process running for 3.9)",
		"ERROR com.example.billing.InvoiceRenderException: template invalid",
		"\tat com.example.billing.Renderer.render(Renderer.java:12)",
		"ERROR com.example.audit.AuditSinkException: sink rejected the batch",
		"\tat com.example.audit.Sink.flush(Sink.java:40)")
	if len(obs) != 2 || obs[0].Detail.Failure.Phase != investigation.PhaseRunning {
		t.Fatalf("failures %+v", obs)
	}
	r = diagnose(t, obs)
	f := r.Findings[0]
	if f.Code != investigation.FindingFailuresUnseparated || len(f.Support) != 2 || !strings.Contains(f.Summary, "InvoiceRenderException; AuditSinkException") ||
		!hasGap(f.Limits, investigation.GapMultipleFailures) {
		t.Fatalf("finding %+v", f)
	}

	// An unhandled failure outranks a handled error logged before it.
	obs = failures(t, "ERROR com.example.cache.CacheWarmupException: warmup skipped",
		"Traceback (most recent call last):", `  File "/app/run.py", line 4, in <module>`, "ValueError: bad input")
	if r := diagnose(t, obs); r.Findings[0].Support[0] != obs[1].ID {
		t.Fatalf("primary %v of %+v", r.Findings[0].Support, obs)
	}

	// A handled warning outside startup is never a candidate.
	obs = failures(t, "WARN com.example.metrics.GaugeException: gauge sampling skipped")
	if _, matched, err := investigation.DiagnoseApplicationFailure(diagnosisCase(obs...)); err != nil || matched {
		t.Fatalf("matched %v err %v for %+v", matched, err, obs)
	}
}

func hasGap(gaps []investigation.Gap, code investigation.GapCode) bool {
	for _, g := range gaps {
		if g.Code == code {
			return true
		}
	}
	return false
}

// Separate stack traces are separate failures; repeats of the same one
// merge into a count; a read keeps at most MaxFailures and counts the rest.
func TestFailureIndependenceAndBounds(t *testing.T) {
	obs := failures(t, "java.lang.IllegalStateException: Failed to open ReportStore", "\tat a.B.c(B.java:1)",
		"java.lang.IllegalArgumentException: Invalid region code", "\tat a.B.d(B.java:2)",
		"java.lang.IllegalStateException: Failed to open ReportStore", "\tat a.B.c(B.java:1)")
	if len(obs) != 2 || obs[0].Detail.Failure.Chain != 1 || obs[0].Detail.Count != 2 || obs[1].Detail.Count != 1 {
		t.Fatalf("failures %+v", obs)
	}
	var many []string
	for i := 0; i < MaxFailures+3; i++ {
		many = append(many, fmt.Sprintf("ERROR com.example.Stage%cException: Failed to load Stage", 'A'+i))
	}
	got := observe(read("app", investigation.RecencyCurrent), many...)
	if len(got.Observations) != MaxFailures || got.Omitted != 3 || got.Recognized != MaxFailures+3 {
		t.Fatalf("observations %d omitted %d recognized %d", len(got.Observations), got.Omitted, got.Recognized)
	}
	if got.Observations[0].Detail.Exception != "com.example.StageAException" ||
		got.Observations[MaxFailures-1].Detail.Exception != fmt.Sprintf("com.example.Stage%cException", 'A'+MaxFailures+2) {
		t.Fatalf("kept %s..%s", got.Observations[0].Detail.Exception, got.Observations[MaxFailures-1].Detail.Exception)
	}
}

// A request record is a request observation only, a cut report is partial,
// and no field keeps message text, a credential or a query.
func TestFailureBoundaries(t *testing.T) {
	got := observe(read("app", investigation.RecencyCurrent),
		"ERROR operation=load_catalog direction=outbound dependency=catalog method=GET route=/v1/items status=404",
		"ERROR com.example.CatalogException: Failed to load Catalog from https://user:"+sentinel+"@catalog.example.test/v1/items?token="+sentinel,
		"ERROR com.example.FeedException: feed https://feeds.example.test/v1/"+sentinel+"/items?sig="+sentinel+" not found")
	if len(got.Observations) != 3 || got.Observations[0].Code != investigation.CodeRequestFailed ||
		got.Observations[0].ID != "log1.1" || got.Observations[1].ID != "log1.failure1" {
		t.Fatalf("observations %+v", got.Observations)
	}
	if d := got.Observations[1].Detail; d.Host != "" || d.Failure.Entity != "" {
		t.Errorf("a reference with user information was kept: %+v", d)
	}
	if d := got.Observations[2].Detail; d.Host != "feeds.example.test" || d.Failure.Entity != "/v1/[redacted]/items" {
		t.Errorf("reference %q %q", d.Host, d.Failure.Entity)
	}
	if text := fmt.Sprintf("%+v", got); strings.Contains(text, sentinel) || strings.Contains(text, "sig=") {
		t.Fatalf("a credential reached an observation: %s", text)
	}

	data := stampAll([]string{"Traceback (most recent call last):", `  File "/app/a.py", line 2, in <module>`,
		"KeyError: 'x'", "java.lang.IllegalStateException: Failed to start Worker", "\tat a.B.c(B.java:1)"})
	r := read("app", investigation.RecencyCurrent)
	r.Truncated = true
	cut := Observe([]byte(data[:len(data)-5]), r)
	if n := len(cut.Observations); n != 2 || !cut.Observations[1].Detail.Failure.Partial || cut.Observations[0].Detail.Failure.Partial {
		t.Fatalf("cut read %+v", cut.Observations)
	}
}

// Python says how two tracebacks are linked. A direct cause explains the
// failure; an exception that was being handled does not, and the final one is
// shown with its own reason and location.
func TestPythonChainLinks(t *testing.T) {
	const during, direct = "During handling of the above exception, another exception occurred:", "The above exception was the direct cause of the following exception:"
	tb := func(file string, exception ...string) []string {
		return append([]string{"Traceback (most recent call last):", `  File "/srv/app/` + file + `", line 7, in run`, "    run()"}, exception...)
	}
	key, refused := tb("settings.py", "KeyError: 'region'"), tb("db.py", "ConnectionRefusedError: [Errno 111] Connection refused")
	pool, start := tb("pool.py", "RuntimeError: database pool exhausted"), tb("main.py", "app.StartupError: worker did not start")
	bare, cut := tb("main.py", "app.StartupError"), tb("cut.py")
	for _, c := range []struct {
		name                                  string
		parts                                 []any
		exception, reason, file, outer, inner string
	}{
		{"one", []any{pool}, "RuntimeError", "database pool exhausted", "pool.py", "", ""},
		{"handled", []any{key, during, pool}, "RuntimeError", "database pool exhausted", "pool.py", "", "KeyError"},
		{"direct cause", []any{refused, direct, start}, "ConnectionRefusedError", "[Errno 111] Connection refused", "db.py", "app.StartupError", ""},
		{"handled, then direct cause", []any{key, during, refused, direct, start}, "ConnectionRefusedError", "[Errno 111] Connection refused", "db.py", "app.StartupError", "KeyError"},
		{"direct cause, then handled", []any{refused, direct, start, during, pool}, "RuntimeError", "database pool exhausted", "pool.py", "", "ConnectionRefusedError"},
		{"handled twice", []any{key, during, refused, during, pool}, "RuntimeError", "database pool exhausted", "pool.py", "", "KeyError"},
		{"the final one has no message", []any{refused, during, bare}, "app.StartupError", "", "main.py", "", "ConnectionRefusedError"},
		{"a traceback between without an exception", []any{key, during, cut, direct, pool}, "RuntimeError", "database pool exhausted", "pool.py", "", "KeyError"},
	} {
		var lines []string
		for _, p := range c.parts {
			if s, ok := p.(string); ok {
				lines = append(lines, "", s, "")
			} else {
				lines = append(lines, p.([]string)...)
			}
		}
		record, _ := json.Marshal(map[string]string{"level": "ERROR", "message": "job failed", "exc_info": strings.Join(lines, "\n")})
		for form, records := range map[string][]string{"lines": lines, "json": {string(record)}} {
			got := failures(t, records...)
			if len(got) != 1 {
				t.Errorf("%s, %s: %d failures", c.name, form, len(got))
				continue
			}
			d := got[0].Detail
			if f := d.Failure; d.Exception != c.exception || f.Reported.Text != c.reason && c.reason != "" || d.File != c.file || f.Outer != c.outer || f.Inner != c.inner ||
				strings.Contains(f.Reported.Text, "region") {
				t.Errorf("%s, %s: %s %q in %s, outer %q, inner %q", c.name, form, d.Exception, f.Reported.Text, d.File, f.Outer, f.Inner)
			}
		}
	}
}
