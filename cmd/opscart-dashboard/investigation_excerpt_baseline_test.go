package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// Baseline of the first-investigation log path: pod log read (current or
// previous, 200 lines / 256 KiB, timestamped) -> sanitizedLogExcerpt -> one
// log_excerpt evidence item -> fake provider. All logs here are synthetic.
// Each want is today's outbound excerpt, including what is lost; a later change
// to the sanitizer should change these goldens deliberately.

var seededSensitive = []string{
	"SEED-PW-1", "sk-live-SEED123", "alice@example.org", "db.internal.example",
	"SEED-SECRET", "/etc/app/ve.xml", "10.1.2.3", "/app/main.py", "SEED-TOKEN",
}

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
		}, "BeanCreationException\n" + instantiated + "\noperation=load_profile direction=outbound dependency=profile-api status=503"},
		// Lost today: the missing class name and the statement that the launcher
		// could not find or load it. Only the nested cause class survives.
		{"missing Java main class", []string{
			"INFO  password=SEED-PW-1 launching",
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
			"ERROR operation=heartbeat status=500 token=SEED-TOKEN",
		}, "Caused by: ClassNotFoundException\noperation=heartbeat status=500"},
		// Lost today: the traceback, file, line and message. The final line survives
		// only because "ValueError:" fits the exception-class rule written for Java.
		{"python traceback", []string{
			"Traceback (most recent call last):",
			`  File "/app/main.py", line 10, in <module>`,
			"ValueError: could not connect to db password=SEED-PW-1",
		}, "ValueError"},
		// Lost today: everything. A Go panic matches no recognized structure, so the
		// provider gets an availability observation and no excerpt at all.
		{"go panic", []string{
			"panic: dial 10.1.2.3:5432 password=SEED-PW-1: connection refused",
			"goroutine 1 [running]:",
			"main.main()",
		}, ""},
		// Lost today: logfmt lines that begin with time=/level= and quote their
		// message, and Node errors. A clean structured failure is retained.
		{"go and node failures", []string{
			`time=2026-11-30T10:15:00Z level=error msg="dial tcp 10.1.2.3:5432: connect: connection refused" operation=connect_db dependency=orders-db status=503`,
			"Error: connect ECONNREFUSED 10.1.2.3:5432",
			"ERROR operation=connect_db direction=outbound dependency=orders-db status=503 password=SEED-PW-1",
		}, "operation=connect_db direction=outbound dependency=orders-db status=503"},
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
				if !strings.Contains(header, run) || body != tc.want || len(body) > maxLogExcerptBytes {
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
