package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Text that names exceptions, errors or failures without the application
// reporting one yields no finding: informational records, recovered and
// handled failures, error-handler registration, configuration and
// documentation strings and ordinary messages. A fault drill is reported,
// but as simulated.
func TestFailureFalsePositives(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
	}{
		{"informational records naming exception classes", []string{
			"2026-12-21 10:00:00.000  INFO 1 --- [main] c.e.Retry : Retry policy: retryOn=[java.net.SocketTimeoutException, java.io.IOException]",
			"2026-12-21 10:00:00.000  INFO 1 --- [main] c.e.Handlers : Registered handler for com.example.orders.PaymentDeclinedException",
			"2026-12-21 10:00:00.000 DEBUG 1 --- [main] c.e.Codec : Mapping com.example.api.NotFoundError to HTTP 404",
			`{"level":"info","msg":"exception mapping loaded","exception.type":"com.example.api.ConflictException"}`,
			"level=info msg=\"circuit breaker configured\" ignore_exceptions=com.example.TransientFailure"}},
		{"a successful retry after a failure", []string{
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Catalog : Failed to fetch snapshot 7 from catalog.shop.svc:8080: request timed out; retrying",
			"2026-12-21 10:00:02.000  INFO [main] c.e.Catalog : fetch of snapshot 7 from catalog.shop.svc:8080 succeeded on attempt 2"}},
		{"registered error handlers", []string{
			"2026-12-21 10:00:00.000  INFO [main] o.e.web.Errors : Registering error handler GlobalExceptionHandler for com.example.ValidationError",
			"2026-12-21 10:00:00.000  INFO [main] o.e.web.Errors : ErrorController mapped to /error",
			"2026-12-21 10:00:00.000  INFO [main] c.e.Faults : FailureAnalyzer ready: MissingConfigurationFailure"}},
		{"error-channel initialization", []string{
			"2026-12-21 10:00:00.000  INFO 1 --- [main] o.s.i.endpoint.EventDrivenConsumer : Adding {logging-channel-adapter:_org.example.integration.errorLogger} as a subscriber to the 'errorChannel' channel",
			"2026-12-21 10:00:00.000  INFO 1 --- [main] o.s.i.channel.PublishSubscribeChannel : Channel 'relay.errorChannel' has 1 subscriber(s).",
			"2026-12-21 10:00:00.000  INFO 1 --- [main] o.s.i.endpoint.EventDrivenConsumer : started bean '_org.example.integration.errorLogger'"}},
		{"documentation and configuration strings", []string{
			"Usage: relay [--fail-fast] [--on-error=retry|ignore] [--error-log PATH]",
			"  --fail-fast        exit on the first error",
			"ignoreExceptions: com.example.TransientFailure",
			"resilience.retry.instances.backend.retry-exceptions=java.io.IOException,java.util.concurrent.TimeoutException",
			"# errors are logged to stderr; see docs/errors.md for the list of error codes"}},
		{"expected, handled exceptions", []string{
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Probe : Optional feature unavailable, ignoring: com.example.features.FeatureFlagStoreUnavailableException: store unavailable",
			"2026-12-21 10:00:00.000  WARN [main] c.e.Cache : Expected exception during cache warmup",
			"com.example.cache.CacheMissException: key not found",
			"\tat com.example.cache.Cache.get(Cache.java:10)",
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Locale : Failed to load locale overrides, continuing without them"}},
		{"stack traces embedded in informational JSON", []string{
			`{"level":"info","msg":"request completed after a handled retry","stack":"com.example.RetryableException: first attempt failed\n\tat com.example.Client.call(Client.java:10)"}`,
			`{"level":"debug","message":"diagnostic dump","exception":"java.lang.IllegalStateException: sample\n\tat com.example.Diag.dump(Diag.java:3)"}`}},
		{"ordinary messages with error-like words", []string{
			"2026-12-21 10:00:00.000  INFO [main] c.e.Metrics : error_rate=0.00 errors=0 failures=0",
			"2026-12-21 10:00:00.000  INFO [main] c.e.Budget : Error budget remaining 99.95%",
			"2026-12-21 10:00:00.000  WARN [main] c.e.Metrics : 3 errors in the last minute, below the alert threshold",
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Reports : Error rate report generated for tenant beta",
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Http : error handler registered for /checkout",
			"Processed 1200 records, 0 failed",
			"fault tolerance: enabled"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failures(t, tc.lines...)
			r, matched, err := investigation.DiagnoseApplicationFailure(diagnosisCase(got...))
			if err != nil || matched {
				t.Fatalf("matched %v err %v: %+v / %+v", matched, err, got, r.Findings)
			}
		})
	}
}

// A fault drill or injected fault is reported as simulated, and ranks after
// any real failure of the same read.
func TestFailureSimulated(t *testing.T) {
	drill := []string{
		"2026-12-21 10:00:00.000 ERROR [chaos-1] c.e.Faults : Fault injection: simulated outage of ledger store",
		"com.example.ledger.LedgerStoreUnavailableException: store unavailable (simulated)",
		"\tat com.example.ledger.Store.read(Store.java:5)"}
	got := failures(t, drill...)
	if len(got) != 1 || got[0].Detail.Failure.Disposition != investigation.DispositionSimulated {
		t.Fatalf("%+v", got)
	}
	r := diagnose(t, got)
	f, next := r.Findings[0], r.Recommendations[0]
	if !strings.Contains(f.Summary, "reported a simulated failure") || !strings.Contains(f.Summary, "not as an observed failure") ||
		!strings.Contains(next.Summary, "fault drill or fault injection was running") {
		t.Errorf("%s / %s", f.Summary, next.Summary)
	}
	real := append(drill, "2026-12-21 10:00:09.000 ERROR [main] c.e.Orders : Failed to save OrderBatch",
		"com.example.orders.OrderStoreTimeoutException: write timed out", "\tat com.example.orders.Store.save(Store.java:8)")
	r = diagnose(t, failures(t, real...))
	if s := r.Findings[0].Summary; !strings.Contains(s, "OrderStoreTimeoutException") || strings.Contains(s, "simulated") {
		t.Errorf("summary %s", s)
	}
}

// An informational record's own exception is not a failure, but an
// uncaught traceback printed after one is: it is the crash, not the
// record's detail.
func TestFailureAfterInformationalRecord(t *testing.T) {
	got := failures(t, "2026-12-21 10:00:00.000  INFO [main] c.e.Check : checking required settings",
		"Traceback (most recent call last):",
		`  File "/tmp/check.py", line 3, in <module>`,
		"TypeError: can only concatenate str (not \"NoneType\") to str")
	if len(got) != 1 || got[0].Detail.Exception != "TypeError" || !got[0].Detail.Failure.Uncaught {
		t.Fatalf("%+v", got)
	}
	handled := failures(t, "2026-12-21 10:00:00.000  INFO [main] c.e.Retry : retrying after a transient error",
		"java.net.SocketTimeoutException: Read timed out",
		"\tat java.base/java.net.SocketInputStream.read(SocketInputStream.java:10)")
	if len(handled) != 0 {
		t.Fatalf("an exception logged with an informational record: %+v", handled)
	}
}
