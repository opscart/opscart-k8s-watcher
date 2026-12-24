package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// unique claims a single cause where the log shows more than one failure.
var unique = []string{"caused the", "root cause", "because of", "the cause is", "led to"}

// With several failures in one read, the finding names the one structure
// ranks first, names the others it cannot order, and never claims a unique
// cause the log does not show.
func TestFailureMultipleReports(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		none    bool     // no finding: nothing stayed a failure
		primary string   // the finding's exception, or its summary's kind
		say     []string // in the summary
		not     []string // not in the summary
		several bool     // GapMultipleFailures
		count   int      // failure observations
	}{
		{name: "an error followed by recovery", none: true, count: 1, lines: []string{
			"2026-12-21 10:00:00.000 ERROR [main] c.e.Inventory : Failed to connect to inventory database: connection refused; retrying in 5s",
			"2026-12-21 10:00:05.000  INFO [main] c.e.Inventory : Connected to inventory database after 2 attempts"}},
		{name: "a recovered error, then an unrelated fatal one", primary: "com.example.pricing.PricingTableMissingException", count: 2,
			say: []string{"while loading PricingTable: com.example.pricing.PricingTableMissingException"}, not: []string{"inventory", "Earlier"}, lines: []string{
				"2026-12-21 10:00:00.000 ERROR [main] c.e.Inventory : Failed to connect to inventory database: connection refused",
				"2026-12-21 10:00:05.000  INFO [main] c.e.Inventory : Connected to inventory database",
				"2026-12-21 10:09:00.000 FATAL [main] c.e.Pricing : Failed to load PricingTable",
				"com.example.pricing.PricingTableMissingException: pricing table is missing",
				"\tat com.example.pricing.Tables.load(Tables.java:31)"}},
		{name: "a handled error, then a later unrelated uncaught one", primary: "java.io.IOException", several: true, count: 2,
			say: []string{"an unhandled exception", "IOException", "Earlier, it also reported BatchFormatInvalidException",
				"does not show whether that is related"}, lines: []string{
				"2026-12-21 10:00:00.000 ERROR [batch-1] c.e.Batch : Failed to process OrderBatch",
				"com.example.batch.BatchFormatInvalidException: invalid record on line 3",
				"\tat com.example.batch.Reader.parse(Reader.java:77)",
				"2026-12-21 10:05:00.000  INFO [main] c.e.Ledger : snapshot scheduled",
				`Exception in thread "main" java.lang.IllegalStateException: Failed to write LedgerSnapshot`,
				"\tat com.example.ledger.Snapshots.write(Snapshots.java:12)",
				"Caused by: java.io.IOException: No space left on device",
				"\tat java.base/java.io.FileOutputStream.writeBytes(Native Method)"}},
		{name: "a startup failure followed by shutdown exceptions", primary: "com.example.feeds.FeedEndpointNotFoundException", count: 2,
			say: []string{"startup failure", "1 later failure reported while the application was stopping is not treated as the initiating failure"},
			not: []string{"CacheClosedException"}, lines: []string{
				"2026-12-21 10:00:00.000  INFO [main] c.e.FeedApplication : Starting FeedApplication v1 using Java 21 with PID 7",
				"2026-12-21 10:00:02.000 ERROR [main] c.e.Feeds : Failed to create FeedReader",
				"com.example.feeds.FeedEndpointNotFoundException: endpoint not found",
				"\tat com.example.feeds.Reader.open(Reader.java:19)",
				"2026-12-21 10:00:02.100  INFO [main] c.e.FeedApplication : Stopping service",
				"2026-12-21 10:00:02.200 ERROR [main] c.e.Cache : Failed to flush cache",
				"com.example.cache.CacheClosedException: cache has been closed",
				"\tat com.example.cache.Cache.flush(Cache.java:50)"}},
		{name: "repeated warnings, then a single fatal error", primary: "com.example.pricing.PricingTableMissingException", count: 1,
			say: []string{"PricingTableMissingException"}, not: []string{"times", "timed out"}, lines: []string{
				"2026-12-21 10:00:00.000  WARN [main] c.e.Quotes : Request to quote service timed out, retrying",
				"2026-12-21 10:00:01.000  WARN [main] c.e.Quotes : Request to quote service timed out, retrying",
				"2026-12-21 10:00:02.000  WARN [main] c.e.Quotes : Request to quote service timed out, retrying",
				"2026-12-21 10:00:03.000  WARN [main] c.e.Quotes : Request to quote service timed out, retrying",
				"2026-12-21 10:00:04.000 FATAL [main] c.e.Pricing : Failed to load PricingTable",
				"com.example.pricing.PricingTableMissingException: pricing table is missing",
				"\tat com.example.pricing.Tables.load(Tables.java:31)"}},
		{name: "two equally plausible independent exceptions", primary: "com.example.tax.TaxRulesInvalidException", several: true, count: 2,
			say: []string{"It also reported ShippingZoneUnavailableException", "does not show whether one caused another"}, lines: []string{
				"2026-12-21 10:00:00.000 ERROR [worker-1] c.e.Tax : Failed to load TaxRules",
				"com.example.tax.TaxRulesInvalidException: rule 12 is invalid",
				"\tat com.example.tax.Rules.load(Rules.java:8)",
				"2026-12-21 10:00:00.010 ERROR [worker-2] c.e.Ship : Failed to fetch ShippingZone",
				"com.example.ship.ShippingZoneUnavailableException: zone service unavailable",
				"\tat com.example.ship.Zones.fetch(Zones.java:44)"}},
		{name: "a chain cut at the start of the read", primary: "com.example.ledger.LedgerLockedException", count: 1,
			say: []string{"LedgerLockedException at Locks.java line 9", "outside the log read"}, lines: []string{
				"\tat com.example.ledger.Store.open(Store.java:120)",
				"\t... 14 more",
				"Caused by: com.example.ledger.LedgerLockedException: ledger is locked by another process",
				"\tat com.example.ledger.Locks.acquire(Locks.java:9)",
				"\t... 16 more"}},
		{name: "interleaved reports from two threads", primary: "com.example.sync.TenantManifestNotFoundException", several: true, count: 2,
			say: []string{"TenantManifestNotFoundException at Sync.java line 10", "reported 2 times",
				"It also reported ExportQuotaExceededException"}, lines: []string{
				"2026-12-21 10:00:00.000 ERROR [pool-1-thread-1] c.e.Sync : Sync of tenant alpha failed",
				"com.example.sync.TenantManifestNotFoundException: manifest not found",
				"\tat com.example.sync.Sync.fetch(Sync.java:10)",
				"2026-12-21 10:00:00.001 ERROR [pool-1-thread-2] c.e.Export : Export of tenant beta failed",
				"com.example.export.ExportQuotaExceededException: export quota exceeded",
				"\tat com.example.export.Export.run(Export.java:20)",
				"2026-12-21 10:00:01.000 ERROR [pool-1-thread-1] c.e.Sync : Sync of tenant alpha failed",
				"com.example.sync.TenantManifestNotFoundException: manifest not found",
				"\tat com.example.sync.Sync.fetch(Sync.java:10)",
				"2026-12-21 10:00:01.001 ERROR [pool-1-thread-2] c.e.Export : Export of tenant beta failed",
				"com.example.export.ExportQuotaExceededException: export quota exceeded",
				"\tat com.example.export.Export.run(Export.java:20)"}},
		{name: "interleaved lines from two printed stack traces", several: true, count: 2,
			say: []string{"does not show whether one caused another"}, lines: []string{
				`Exception in thread "sync" com.example.sync.TenantManifestNotFoundException: manifest not found`,
				`Exception in thread "export" com.example.export.ExportQuotaExceededException: export quota exceeded`,
				"\tat com.example.sync.Sync.fetch(Sync.java:10)",
				"\tat com.example.export.Export.run(Export.java:20)"}},
		{name: "a JSON error record, then an uncaught traceback", primary: "app.errors.LoginRejectedError", several: true, count: 2,
			say: []string{"an unhandled exception: app.errors.LoginRejectedError at client.py line 7",
				"Earlier, it also reported a failure to call PaymentApi"}, lines: []string{
				`{"level":"error","msg":"Failed to call PaymentApi","error":"gateway unavailable"}`,
				"Traceback (most recent call last):",
				`  File "/srv/app/client.py", line 7, in connect`,
				"app.errors.LoginRejectedError: login rejected"}},
		{name: "timestamp-prefixed multiline stack trace", primary: "com.example.billing.InvoiceStoreUnavailableException", count: 1,
			say: []string{"while writing InvoiceBatch", "InvoiceStoreUnavailableException at Store.java line 33",
				"reported inside BillingRunException"}, lines: []string{
				"2026-12-21T10:00:00.000Z ERROR [main] c.e.Billing : Billing run aborted",
				"2026-12-21T10:00:00.000Z com.example.billing.BillingRunException: Failed to write InvoiceBatch",
				"2026-12-21T10:00:00.000Z \tat com.example.billing.Run.write(Run.java:70)",
				"2026-12-21T10:00:00.000Z Caused by: com.example.billing.InvoiceStoreUnavailableException: store unavailable",
				"2026-12-21T10:00:00.000Z \tat com.example.billing.Store.put(Store.java:33)",
				"2026-12-21T10:00:00.000Z \t... 9 more"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failures(t, tc.lines...)
			if len(got) != tc.count {
				t.Fatalf("%d failures, want %d: %+v", len(got), tc.count, got)
			}
			r, matched, err := investigation.DiagnoseApplicationFailure(diagnosisCase(got...))
			if err != nil || matched == tc.none {
				t.Fatalf("matched %v err %v: %+v", matched, err, got)
			}
			if tc.none {
				return
			}
			f := r.Findings[0]
			primary := r.Recommendations[0].Support[0]
			for _, o := range got {
				if o.ID == primary && tc.primary != "" && o.Detail.Exception != tc.primary {
					t.Errorf("primary %s, want %s", o.Detail.Exception, tc.primary)
				}
			}
			for _, w := range tc.say {
				if !strings.Contains(f.Summary, w) {
					t.Errorf("summary lacks %q: %s", w, f.Summary)
				}
			}
			for _, w := range append(tc.not, unique...) {
				if strings.Contains(f.Summary, w) {
					t.Errorf("summary says %q: %s", w, f.Summary)
				}
			}
			if hasGap(f.Limits, investigation.GapMultipleFailures) != tc.several || !hasGap(f.Limits, investigation.GapCauseUnverified) {
				t.Errorf("limits %+v", f.Limits)
			}
		})
	}
}
