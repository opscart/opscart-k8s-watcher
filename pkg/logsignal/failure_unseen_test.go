package logsignal

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// unseenCase is a failure of an invented service, library and exception
// type, in one runtime's own format. Its words must yield a useful finding
// although production code has never seen them.
type unseenCase struct {
	name, domain string
	lines        []string
	want         want
	summary      []string // what the finding's summary must say
}

func unseenCases() []unseenCase {
	spring := func(level, msg string) string {
		return "2026-12-21 10:00:00.123 " + level + " 1 --- [           main] c.e.svc.Worker                           : " + msg
	}
	return []unseenCase{
		{"java messaging subscription", "cloud messaging", []string{
			spring("ERROR", "Consumer bootstrap failed"),
			"io.zephyrmq.client.errors.SubscriptionNotFoundException: subscription 'orders-sub' does not exist on zephyr://ns-east.example.test/orders",
			"\tat io.zephyrmq.client.Subscriptions.attach(Subscriptions.java:212)",
			"\tat com.example.svc.Worker.start(Worker.java:40)"},
			want{exception: "io.zephyrmq.client.errors.SubscriptionNotFoundException", format: investigation.FormatJVM,
				condition: investigation.ConditionNotFound, subject: "subscription", host: "ns-east.example.test",
				entity: "/orders", file: "Subscriptions.java", line: 212},
			[]string{"SubscriptionNotFoundException at Subscriptions.java line 212", "the subscription could not be found",
				"ns-east.example.test/orders"}},
		{"java storage chained timeout", "storage", []string{
			spring("ERROR", "Archive sync failed"),
			"org.acme.blobvault.VaultContainerUnavailableException: Failed to open ArchiveContainer",
			"\tat org.acme.blobvault.Vault.open(Vault.java:91)",
			"Caused by: org.acme.blobvault.transport.ShardHandshakeTimeoutException: handshake timed out after 30000 ms",
			"\tat org.acme.blobvault.transport.Shard.handshake(Shard.java:310)",
			"\t... 12 more"},
			want{exception: "org.acme.blobvault.transport.ShardHandshakeTimeoutException",
				outer: "org.acme.blobvault.VaultContainerUnavailableException", chain: 2, format: investigation.FormatJVM,
				condition: investigation.ConditionTimedOut, subject: "shard_handshake", operation: "open_ArchiveContainer",
				file: "Shard.java", line: 310},
			[]string{"while opening ArchiveContainer", "ShardHandshakeTimeoutException at Shard.java line 310",
				"reported inside VaultContainerUnavailableException", "the shard handshake timed out"}},
		{"python database without a conventional suffix", "database", []string{
			"Traceback (most recent call last):",
			`  File "/srv/ledger/app.py", line 12, in <module>`,
			"    main()",
			`  File "/srv/ledger/repo.py", line 77, in fetch`,
			"    rows = shard.query(sql)",
			"quillstore.errors.LedgerShardOffline: shard 4 is offline"},
			want{exception: "quillstore.errors.LedgerShardOffline", format: investigation.FormatPython,
				file: "repo.py", line: 77, uncaught: true},
			[]string{"an unhandled exception: quillstore.errors.LedgerShardOffline at repo.py line 77"}},
		{"python authentication", "authentication", []string{
			"Traceback (most recent call last):",
			`  File "/app/auth.py", line 30, in login`,
			"aurorapass.exceptions.TokenAudienceUnauthorizedError: audience 'ledger-api' unauthorized for this client"},
			want{exception: "aurorapass.exceptions.TokenAudienceUnauthorizedError", format: investigation.FormatPython,
				condition: investigation.ConditionUnauthenticated, subject: "token_audience", file: "auth.py", line: 30},
			[]string{"TokenAudienceUnauthorizedError at auth.py line 30", "the token audience rejected authentication"}},
		{".NET third-party payment gateway", "third-party dependency", []string{
			"Unhandled exception. Fabrikam.Payments.Gateway.GatewayQuotaExceededException: Daily quota exceeded for merchant",
			" ---> Tailspin.Http.UpstreamThrottledException: upstream returned 429",
			"   at Tailspin.Http.Client.SendAsync(Request r) in /src/Tailspin/Client.cs:line 58",
			"   --- End of inner exception stack trace ---",
			"   at Fabrikam.Payments.Gateway.Charge() in /src/Gateway/Charge.cs:line 21"},
			want{exception: "Tailspin.Http.UpstreamThrottledException", outer: "Fabrikam.Payments.Gateway.GatewayQuotaExceededException",
				chain: 2, file: "Client.cs", line: 58, uncaught: true},
			[]string{"UpstreamThrottledException at Client.cs line 58", "reported inside GatewayQuotaExceededException"}},
		{".NET storage in a log record", "storage", []string{
			"fail: Northwind.Archive.Worker[0]",
			"      Northwind.Storage.ArchiveTierUnavailableException: Failed to read archive tier cold-7",
			"         at Northwind.Storage.Tiers.Read() in /src/Storage/Tiers.cs:line 144"},
			want{exception: "Northwind.Storage.ArchiveTierUnavailableException", condition: investigation.ConditionUnavailable,
				subject: "archive_tier", operation: "read_archive_tier", file: "Tiers.cs", line: 144},
			[]string{"while reading archive tier: Northwind", "ArchiveTierUnavailableException at Tiers.cs line 144", "the archive tier is unavailable"}},
		{"node messaging uncaught", "cloud messaging", []string{
			"/app/node_modules/@tailspin/eventmesh/lib/client.js:212",
			"      throw new TopicBindingMissingError(`binding ${name} missing`);",
			"      ^",
			"",
			"TopicBindingMissingError: binding orders-in missing",
			"    at Client.bind (/app/node_modules/@tailspin/eventmesh/lib/client.js:212:13)",
			"    at async main (/app/src/index.js:18:3) {",
			"  code: 'ETOPICBINDING'",
			"}"},
			want{exception: "TopicBindingMissingError", format: investigation.FormatNode, condition: investigation.ConditionMissing,
				subject: "topic_binding", code: "ETOPICBINDING", file: "client.js", line: 212, uncaught: true},
			[]string{"TopicBindingMissingError at client.js line 212", "the topic binding is missing", "ETOPICBINDING"}},
		{"node database rejection", "database", []string{
			"node:internal/process/promises:289",
			"            triggerUncaughtException(err, true /* fromPromise */);",
			"            ^",
			"",
			"OrbitPoolDrainedError: Failed to acquire OrbitConnection: pool drained",
			"    at OrbitPool.acquire (/app/node_modules/orbitdb/pool.js:88:11) {",
			"  code: 'ORBIT_POOL_DRAINED'",
			"}"},
			want{exception: "OrbitPoolDrainedError", format: investigation.FormatNode, code: "ORBIT_POOL_DRAINED",
				operation: "acquire_OrbitConnection", file: "pool.js", line: 88, uncaught: true},
			[]string{"while acquiring OrbitConnection: OrbitPoolDrainedError at pool.js line 88"}},
		{"go panic in a data catalog", "storage", []string{
			"panic: lakehouse: catalog snapshot is missing",
			"",
			"goroutine 1 [running]:",
			"main.loadCatalog(0xc000123456)",
			"\t/src/cmd/ingest/main.go:57 +0x1d",
			"main.main()",
			"\t/src/cmd/ingest/main.go:21 +0x25"},
			want{kind: investigation.KindPanic, format: investigation.FormatGo, condition: investigation.ConditionMissing,
				file: "main.go", line: 57, uncaught: true},
			[]string{"reported a runtime panic", "at main.go line 57", "something it requires is missing"}},
		{"go structured fatal", "database", []string{
			`{"level":"fatal","ts":1766311200.5,"caller":"store/open.go:44","msg":"failed to open LedgerStore","error":"open /var/lib/ledger/LOCK: resource temporarily unavailable"}`},
			want{kind: investigation.KindErrorRecord, format: investigation.FormatStructured, operation: "open_LedgerStore",
				condition: investigation.ConditionUnavailable},
			[]string{"an error while opening LedgerStore", "something it requires is unavailable"}},
		{"go klog wrapped error", "third-party dependency", []string{
			`E1221 10:00:00.000000       1 controller.go:88] "Reconcile failed" err="failed to fetch QuotaPlan: rpc error: code = Unavailable desc = upstream unreachable"`},
			want{kind: investigation.KindErrorRecord, operation: "fetch_QuotaPlan", condition: investigation.ConditionUnavailable},
			[]string{"while fetching QuotaPlan"}},
	}
}

// Failures of unfamiliar services, libraries and exception types are read
// as usefully as familiar ones: type, location, operation, condition and
// resource come from structure and generic words alone.
func TestFailureUnfamiliarServices(t *testing.T) {
	domains := map[string]bool{}
	for _, tc := range unseenCases() {
		t.Run(tc.name, func(t *testing.T) {
			got := failures(t, tc.lines...)
			if len(got) != 1 {
				t.Fatalf("%d failures: %+v", len(got), got)
			}
			tc.want.check(t, got[0])
			s := diagnose(t, got).Findings[0].Summary
			for _, w := range tc.summary {
				if !strings.Contains(s, w) {
					t.Errorf("summary lacks %q: %s", w, s)
				}
			}
		})
		domains[tc.domain] = true
	}
	if len(domains) != 5 {
		t.Errorf("domains covered: %v", domains)
	}
}

// No production source names any service, library or exception type the
// unfamiliar cases use: they are read by structure, not recognized.
func TestFailureNamesAreNotKnown(t *testing.T) {
	var source strings.Builder
	for _, dir := range []string{".", filepath.Join("..", "investigation")} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			source.Write(data)
		}
	}
	src := strings.ToLower(source.String())
	known := func(name string) bool { return regexp.MustCompile(`\b` + name).MatchString(src) }
	for _, name := range []string{"zephyr", "subscriptionnotfound", "blobvault", "shardhandshake", "quillstore",
		"ledgershard", "aurorapass", "tokenaudience", "fabrikam", "tailspin", "northwind", "archivetier",
		"eventmesh", "topicbinding", "orbitdb", "orbitpool", "lakehouse", "ledgerstore", "quotaplan",
		"servicebus", "messagingentity", "azure", "spring", "kafka", "rabbit", "hikari", "postgres", "redis"} {
		if known(name) {
			t.Errorf("production code names %q", name)
		}
	}
}
