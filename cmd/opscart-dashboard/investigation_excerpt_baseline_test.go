package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// Baseline of the first-investigation log path: pod log read (current or
// previous, 200 lines / 256 KiB, timestamped) -> failureContextExcerpt -> one
// log_excerpt evidence item -> fake provider. All logs here are synthetic.
// Each want is the outbound excerpt, including what is dropped as unrelated.

// Credentials and unrelated personal data. Diagnostic endpoints, hostnames and
// resource identifiers inside a failure's own message are kept by design.
var seededSensitive = []string{"SEED-PW-1", "sk-live-SEED123", "alice@example.org", "db.internal.example", "SEED-SECRET", "SEED-TOKEN"}

func TestFirstInvestigationExcerptBaseline(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient' from /etc/app/ve.xml password=SEED-PW-1; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	for _, tc := range []struct {
		name  string
		lines []string
		want  string // excerpt body after the container/run header
	}{
		{"sdk certificate failure with unrelated adjacent records", []string{
			"INFO  c.e.app.Startup : Starting for user=alice@example.org",
			`{"level":"info","msg":"health ok","status":200}`,
			wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative,
			"WARN  c.e.app.Pool : retry token=sk-live-SEED123 host=db.internal.example",
			"ERROR operation=load_profile dependency=profile-api direction=outbound status=503 secret=SEED-SECRET",
		}, "org.example.boot.BeanCreationException: Error creating bean 'veClient' from /etc/app/ve.xml password=[REDACTED]; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object\n" +
			"  at org.springframework.beans.factory.support.AbstractAutowireCapableBeanFactory.initializeBean(AbstractAutowireCapableBeanFactory.java:1786)\n" +
			"Caused by: example.sdk.VeException: Failed to instantiate LibraryContext object, status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT\n" +
			"  at com.acme.ve.LibraryContext.init(LibraryContext.java:88)\n" +
			"Caused by: example.sdk.VeExceptionNative: C API error stack: /opt/example/lib/libve.so frame 3\n" +
			"  at example.sdk.VeExceptionNative.<init>(VeExceptionNative.java:23)\n" +
			"operation=load_profile direction=outbound dependency=profile-api status=503"},
		// The launcher message, its class name and the nested cause all survive.
		{"missing Java main class", []string{
			"INFO  password=SEED-PW-1 launching",
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
			"ERROR operation=heartbeat status=500 token=SEED-TOKEN",
		}, "Error: Could not find or load main class com.example.missing.Main\nCaused by: java.lang.ClassNotFoundException: com.example.missing.Main\noperation=heartbeat status=500"},
		// The traceback's failing frame (without directories) and the exception message
		// survive; the password in the message does not.
		{"python traceback", []string{
			"Traceback (most recent call last):",
			`  File "/app/main.py", line 10, in <module>`,
			"ValueError: could not connect to db password=SEED-PW-1",
		}, "Traceback (most recent call last):\n  File \"main.py\", line 10, in <module>\nValueError: could not connect to db password=[REDACTED]"},
		// The endpoint survives. The reason after the unquoted password does not,
		// since nothing says where that password ends; nor does the stack.
		{"go panic", []string{
			"panic: dial 10.1.2.3:5432 password=SEED-PW-1: connection refused",
			"goroutine 1 [running]:",
			"main.main()",
		}, "panic: dial 10.1.2.3:5432 password=[WITHHELD]\n[withheld: credential_boundary_unclear]"},
		// Nothing but routine records: no excerpt is sent, only an availability note.
		{"routine records only", []string{"INFO started", "INFO ready"}, ""},
		// A logfmt failure and a Node error keep their endpoints; the structured
		// failure keeps only its fixed fields, never the password.
		{"go and node failures", []string{
			`time=2026-11-30T10:15:00Z level=error msg="dial tcp 10.1.2.3:5432: connect: connection refused" operation=connect_db dependency=orders-db status=503`,
			"Error: connect ECONNREFUSED 10.1.2.3:5432",
			"ERROR operation=connect_db direction=outbound dependency=orders-db status=503 password=SEED-PW-1",
		}, "time=2026-11-30T10:15:00Z level=error msg=\"dial tcp 10.1.2.3:5432: connect: connection refused\" operation=connect_db dependency=orders-db status=503\nError: connect ECONNREFUSED 10.1.2.3:5432\noperation=connect_db direction=outbound dependency=orders-db status=503"},
	} {
		for _, previous := range []bool{false, true} {
			run := "run=current"
			if previous {
				run = "run=previous"
			}
			t.Run(tc.name+"/"+run, func(t *testing.T) {
				request := firstInvestigationRequest(t, previous, stamped(tc.lines...))
				encoded, _ := json.Marshal(request)
				for _, seed := range seededSensitive {
					if strings.Contains(string(encoded), seed) {
						t.Errorf("seeded value %q crossed the provider boundary", seed)
					}
				}
				var excerpt *aianalysis.EvidenceItem
				for i, item := range request.Evidence {
					if item.Type == aianalysis.EvidenceLogExcerpt {
						excerpt = &request.Evidence[i]
					}
				}
				if tc.want == "" {
					if excerpt != nil || !strings.Contains(string(encoded), "observed=no_shareable_diagnostic_excerpt") || !strings.Contains(string(encoded), run) {
						t.Fatalf("expected a no-shareable-excerpt observation for %s, got %s", run, encoded)
					}
					for _, item := range request.Evidence {
						if item.Summary == "Container log availability" {
							t.Logf("outbound: no log_excerpt item; availability item: %s", item.Details)
						}
					}
					return
				}
				if excerpt == nil {
					t.Fatalf("no log excerpt in %s", encoded)
				}
				header, body, _ := strings.Cut(excerpt.Details, "\n")
				if !strings.Contains(header, run) || body != tc.want || len(body) > maxFailureContextBytes {
					t.Errorf("header=%q\nexcerpt=%q\nwant   =%q", header, body, tc.want)
				}
				t.Logf("outbound excerpt:\n%s", excerpt.Details)
			})
		}
	}
}

func TestFirstInvestigationWithoutLogs(t *testing.T) {
	for _, previous := range []bool{false, true} {
		request := firstInvestigationRequest(t, previous, "")
		for _, item := range request.Evidence {
			if item.Type == aianalysis.EvidenceLogExcerpt {
				t.Fatalf("empty log produced an excerpt: %+v", item)
			}
		}
		var found string
		for _, item := range request.Evidence {
			if item.Summary == "Container log availability" {
				found = item.Details
			}
		}
		want := "container=app; run=current; observed_restart_count=0; observed=empty_log_stream"
		if previous {
			want = "container=app; run=previous; observed_restart_count=1; observed=empty_log_stream"
		}
		if found != want {
			t.Errorf("availability = %q, want %q", found, want)
		}
		t.Logf("outbound availability item: %s", found)
	}
}
