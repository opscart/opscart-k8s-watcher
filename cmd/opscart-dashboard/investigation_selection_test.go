package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The selection of one log as the response states it, checked by structured
// fields: which failure leads, why, what became of it, and what is left out.
// The scenario names are the ones of the approved engineering set.

const (
	starting    = "INFO Starting OrderService using Java 21"
	redisFails  = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused"
	redisWorks  = "INFO Reconnected to redis-0.cache.svc:6379 successfully"
	dbFails     = "ERROR Failed to connect to orders-db.data.svc:5432: connection refused"
	dbWorks     = "INFO Connection to orders-db.data.svc:5432 established"
	secretFatal = "FATAL Application run failed: client secret expired for identity.example.com: AADSTS7000222"
	poolWarns   = "WARN [exec-1] HikariPool-1 - Connection is not available, request timed out after 30000ms (total=10, active=10, idle=0, waiting=24)"
	drillFails  = `{"level":50,"msg":"Simulated failure injected by chaos experiment pod-kill-42","chaos":true}`
)

func generated(n int, f func(int) string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

func servedOrders(n int) []string {
	return generated(n, func(i int) string {
		return fmt.Sprintf("INFO [http-%d] access GET /v1/orders/%d 200 %dms", i%8, i, 5+i%40)
	})
}

func times(n int, line string) []string {
	return generated(n, func(int) string { return line })
}

// backgroundFailure is one of many failures that concern different peers.
func backgroundFailure(i int) string {
	switch i % 3 {
	case 0:
		return fmt.Sprintf("ERROR Failed to export metrics to otel-%d.obs.svc:4317: connection refused", i)
	case 1:
		return fmt.Sprintf("ERROR Failed to send trace batch to zipkin-%d.obs.svc:9411: timed out, will retry", i)
	}
	return fmt.Sprintf("ERROR Failed to close session on worker-%d.pool.svc:7000: connection reset", i)
}

// among places line at position at of n background failures.
func among(n, at int, line string) []string {
	out := generated(n, backgroundFailure)
	out[at] = line
	return out
}

// longLog is 50,000 lines of which the collection reads 1-800 and
// 45,001-50,000, with set at those line numbers.
func longLog(set map[int]string) []string {
	out := generated(50000, func(i int) string {
		s := fmt.Sprintf("INFO batch item %d stored in the partition for the daily settlement run of the region with checksum verified and committed", i)
		return s + strings.Repeat("x", max(0, 131-len(s)))
	})
	out[800] += strings.Repeat("y", 900) // reaches the first read's byte limit
	for n, line := range set {
		out[n-1] = line
		if n <= 800 {
			out[n-1] += strings.Repeat(" ", max(0, 131-len(line)))
		}
	}
	return out
}

func lines(parts ...any) []string {
	var out []string
	for _, p := range parts {
		switch v := p.(type) {
		case string:
			out = append(out, strings.Split(v, "\n")...)
		case []string:
			out = append(out, v...)
		}
	}
	return out
}

// analyzeLines runs one production analysis of messages, one second apart.
func analyzeLines(t *testing.T, mode string, messages []string) (*localDiagnosisView, combinedDiagnosis) {
	t.Helper()
	return analyzePod(t, mode, messages, nil)
}

// analyzePod is analyzeLines with events of the pod, which event builds.
func analyzePod(t *testing.T, mode string, messages []string, event func(*corev1.Pod) corev1.Event) (*localDiagnosisView, combinedDiagnosis) {
	t.Helper()
	stamped := make([]string, len(messages))
	for i, m := range messages {
		stamped[i] = fmt.Sprintf("2026-01-01T%02d:%02d:%02dZ ", i/3600, i/60%60, i%60) + m
	}
	h, pod, data, run, id := replayCluster(t, stamped, mode)
	if event != nil {
		e := event(pod)
		if _, err := h.clients["lab"].CoreV1().Events(pod.Namespace).Create(context.Background(), &e, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	log := []byte(strings.Join(data, "\n") + "\n")
	h.srv.podLogReader = logServer(func() []byte { return log }, nil)
	inv, err := h.srv.investigateLocalLogs(context.Background(), h.clients["lab"], h.srv.getState("lab").scan.ownershipIndex(),
		localLogRequest{cluster: "lab", namespace: pod.Namespace, pod: pod.Name, podUID: string(pod.UID), workload: "Pod/" + pod.Name,
			container: "app", containerID: id, previous: run == "previous"})
	if err != nil {
		t.Fatal(err)
	}
	return h.srv.localView("lab", inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, investigation.LogsRequested), inv.diagnosis
}

// reportedBy is the reason and peer the observation id holds.
func reportedBy(d combinedDiagnosis, id string) string {
	for _, o := range d.Case.Evidence {
		if o.ID == id {
			return o.Detail.Exception + " " + o.Detail.Host + " " + o.Detail.Failure.Reported.Text
		}
	}
	return ""
}

type selectionCase struct {
	name, mode string
	log        []string
	result     string
	reason     string   // not checked when empty
	cited      []string // what each cited failure reports, the leading one first
	recovery   string   // of the first cited one
	phase      string   // likewise
	count      int      // likewise
	aside      diagSelection
}

func (tc selectionCase) check(t *testing.T) {
	v, d := analyzeLines(t, tc.mode, tc.log)
	s := v.Logs.Selection
	if s == nil || s.Result != tc.result || tc.reason != "" && s.Reason != tc.reason {
		t.Fatalf("selection %+v, want %s %s", s, tc.result, tc.reason)
	}
	if len(s.Cited) < len(tc.cited) || len(tc.cited) == 0 && len(s.Cited) > 0 || (s.Selected != "") != (tc.result == "selected") {
		t.Fatalf("selected %q of %v", s.Selected, s.Cited)
	}
	for i, want := range tc.cited {
		if got := reportedBy(d, s.Cited[i]); !strings.Contains(got, want) {
			t.Fatalf("cited %d is %q, want %q", i, got, want)
		}
	}
	if s.Recovered < tc.aside.Recovered || s.Simulated != tc.aside.Simulated || s.Handled != tc.aside.Handled ||
		s.Cleanup != tc.aside.Cleanup || s.Unproven != tc.aside.Unproven {
		t.Errorf("aside %+v, want %+v", *s, tc.aside)
	}
	if len(tc.cited) == 0 {
		if v.Primary != nil && strings.HasPrefix(v.Primary.Code, "application_") {
			t.Fatalf("finding %+v", v.Primary)
		}
		return
	}
	i := slices.IndexFunc(v.Logs.Failures, func(f diagFailure) bool { return f.Evidence == s.Cited[0] })
	if i < 0 {
		t.Fatalf("no failure for %s in %+v", s.Cited[0], v.Logs.Failures)
	}
	f := v.Logs.Failures[i]
	if tc.recovery != "" && f.Recovery != tc.recovery || tc.phase != "" && f.Phase != tc.phase || tc.count > 0 && f.Count != tc.count {
		t.Errorf("failure %+v, want %s %s %d", f, tc.recovery, tc.phase, tc.count)
	}
	code := map[string]string{"selected": "application_failure_reported", "ambiguous": "application_failures_unseparated",
		"insufficient": "application_failure_conflicting"}[tc.result]
	if v.Primary == nil || v.Primary.Code != code {
		t.Fatalf("finding %+v, want %s", v.Primary, code)
	}
	// A corroborated failure also rests on the specification.
	logged := slices.DeleteFunc(slices.Clone(v.Primary.Support), func(id string) bool { return !strings.HasPrefix(id, "log") })
	if len(logged) == 0 || len(logged) > len(s.Cited) || !slices.Equal(logged, s.Cited[:len(logged)]) {
		t.Errorf("the finding does not follow the selection: %+v", v.Primary)
	}
}

func TestSelectionAmongCompetingFailures(t *testing.T) {
	work := servedOrders(60)
	pool := generated(40, func(i int) string {
		return []string{poolWarns, "ERROR [exec-1] Servlet.service() threw exception: org.springframework.jdbc.CannotGetJdbcConnectionException: Failed to obtain JDBC Connection",
			"INFO [http-1] access GET /v1/orders/1 200 5ms", "INFO [http-2] access GET /v1/orders/2 200 5ms"}[i%4]
	})
	const metrics = "ERROR Failed to send metrics to statsd-exporter.obs.svc:9125: connection refused"
	for _, tc := range []selectionCase{
		{name: "CF-01 pool exhaustion beside telemetry and a wrapper", mode: "unready", result: "selected", reason: "blocked_work", cited: []string{"Connection is not available"}, count: 10, recovery: "recovery_unknown",
			log: lines(starting, "INFO HikariPool-1 - Start completed.", metrics, pool)},
		{name: "CF-03 one order, three failures", mode: "unready", result: "ambiguous", cited: []string{"pay.example.com", "ledger.example.com", "orders-db"},
			log: lines(work, "ERROR [w1] Failed to authorize payment 81 at pay.example.com:443: timed out", "ERROR [w1] Failed to post entry 81 to ledger.example.com:8443: rejected",
				"ERROR [w1] Failed to save outcome 81 to orders-db.data.svc:5432: connection reset", work)},
		{name: "CF-04 a worker stopped and nothing says why", mode: "unready", result: "ambiguous", cited: []string{"inventory.example.com", "pay.example.com"},
			log: lines(work, "ERROR Failed to reserve stock at inventory.example.com:8080: timed out", "ERROR Failed to charge card at pay.example.com:443: denied",
				"ERROR a worker stopped processing order 55", work)},
		{name: "CF-05 one payment refused and accepted", mode: "unready", result: "insufficient", reason: "contradicted", cited: []string{"pay.example.com"},
			log: lines(work, "INFO payment 90 accepted by pay.example.com:443", "ERROR Failed to charge payment 90 at pay.example.com:443: refused by issuer",
				"INFO payment 90 accepted by pay.example.com:443", work)},
		{name: "CF-06 stale cache and ledger timeout", mode: "unready", result: "ambiguous", cited: []string{"redis-0", "ledger.example.com"},
			log: lines(work, "ERROR Failed to refresh price cache from redis-0.cache.svc:6379: snapshot is stale", "ERROR Failed to post entry to ledger.example.com:8443: timed out", work)},
		{name: "CF-07 metrics twenty times beside pool exhaustion", mode: "unready", result: "selected", reason: "blocked_work", cited: []string{"acquire connection"}, count: 2,
			log: lines(work, "ERROR Failed to acquire connection from pool: timed out after 30000ms", times(10, metrics), "ERROR Failed to acquire connection from pool: timed out after 30000ms", times(10, metrics))},
		{name: "CF-07 metrics forwarding is the work", mode: "unready", result: "selected", reason: "only_candidate", cited: []string{"collector.obs.svc"}, count: 20,
			log: lines("INFO metrics forwarder ready", times(20, "ERROR Failed to forward metrics batch to collector.obs.svc:4317: connection refused"))},
		{name: "CF-07 telemetry ends the application", mode: "backoff", result: "selected", reason: "terminal", cited: []string{"telemetry"}, phase: "startup",
			log: lines(starting, times(5, dbFails), "FATAL Application run failed: telemetry initialization failed: exporter endpoint is invalid")},
		{name: "IL-03 one code, two endpoints", mode: "unready", result: "ambiguous", cited: []string{"orders-db", "ledger-db"},
			log: lines("ERROR [w1] request failed: com.example.DbException: ORA-12514 listener refused at orders-db.data.svc:1521",
				"ERROR [w2] request failed: com.example.StoreException: ORA-12514 listener refused at ledger-db.data.svc:1521", work)},
		{name: "IL-04 traces of two workers", mode: "unready", result: "ambiguous", cited: []string{"IllegalStateException", "ConnectException"},
			log: lines("ERROR [w1] job failed\njava.lang.IllegalStateException: job 1 failed\n    at a.J.run(J.java:1)",
				"ERROR [w2] job failed\njava.lang.RuntimeException: job 2 failed\n    at b.K.run(K.java:2)\nCaused by: java.net.ConnectException: ledger-db refused\n    at c.L.go(L.java:3)", work)},
	} {
		t.Run(tc.name, tc.check)
	}
	t.Run("CF-02 a named abort leads", selectionCase{mode: "backoff", result: "selected", cited: []string{"subscription"}, count: 6, aside: diagSelection{Recovered: 1, Cleanup: 1},
		log: lines(starting, redisFails, redisWorks, times(5, "ERROR Failed to initialize subscription orders-sub at bus.example.com:5671: entity not found"),
			"FATAL Aborting: Failed to initialize subscription orders-sub at bus.example.com:5671: entity not found", "INFO shutting down",
			"ERROR Failed to close session on redis-0.cache.svc:6379: already closed")}.check)
}

func TestSelectionFollowsRecovery(t *testing.T) {
	work := servedOrders(60)
	for _, tc := range []selectionCase{
		{name: "RR-01 same peer and operation", mode: "unready", result: "quiet", reason: "accounted_for", aside: diagSelection{Recovered: 1}, log: lines(work, redisFails, redisWorks, work)},
		{name: "RR-02 another peer recovered", mode: "unready", result: "selected", cited: []string{"kafka-0"}, recovery: "unresolved",
			log: lines(work, "ERROR Failed to connect to broker kafka-0:9092: connection refused", "INFO Reconnected to broker rabbit-1:5672 successfully", work)},
		{name: "RR-03 another partition recovered", mode: "unready", result: "selected", cited: []string{"partition 7"}, recovery: "recovery_unknown",
			log: lines(work, "ERROR Failed to open ledger partition 7: permission denied", "INFO Ledger partition 3 recovered", work)},
		{name: "RR-04 a connection is not a publish", mode: "unready", result: "selected", cited: []string{"publish order"}, recovery: "unresolved",
			log: lines(work, "ERROR Failed to publish order 77 to kafka-0.msg.svc:9092: timed out", "INFO Reconnected to kafka-0.msg.svc:9092 successfully", work)},
		{name: "RR-05 failed again after recovery", mode: "unready", result: "selected", cited: []string{"redis-0"}, recovery: "unresolved", count: 2,
			log: lines(work, redisFails, redisWorks, work, redisFails)},
		{name: "RR-06 one of two brokers recovered", mode: "unready", result: "selected", reason: "only_candidate", cited: []string{"kafka-1"}, recovery: "unresolved", aside: diagSelection{Recovered: 1},
			log: lines(work, "ERROR Failed to connect to broker kafka-0:9092: connection refused", "ERROR Failed to connect to broker kafka-1:9092: connection refused",
				"INFO Reconnected to broker kafka-0:9092 successfully", work)},
		{name: "IL-02 one of two workers recovered", mode: "unready", result: "selected", cited: []string{"ledger-db"}, recovery: "unresolved", count: 6, aside: diagSelection{Recovered: 1},
			log: lines(generated(12, func(i int) string {
				return []string{"ERROR [w1] Failed to connect to orders-db.data.svc:5432: connection refused", "ERROR [w2] Failed to connect to ledger-db.data.svc:5432: connection refused"}[i%2]
			}), "INFO [w1] Connection to orders-db.data.svc:5432 established", work)},
		{name: "served requests are not a recovery", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", log: lines(dbFails, servedOrders(200))},
		{name: "another port of the same host", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved",
			log: lines(dbFails, "INFO Connection to orders-db.data.svc:9187 established")},
	} {
		t.Run(tc.name, tc.check)
	}
}

// A recovery that names nothing leaves the recovery unknown and decides
// nothing else, unless Kubernetes shows the container working.
func TestSelectionAfterAnUnnamedRecovery(t *testing.T) {
	work := servedOrders(60)
	const unnamed = "INFO Connection re-established"
	for _, tc := range []selectionCase{
		{name: "ready, isolated", mode: "ready", result: "quiet", reason: "not_confirmed", aside: diagSelection{Unproven: 1}, log: lines(work, dbFails, unnamed, work)},
		{name: "ready, repeated before it", mode: "ready", result: "quiet", reason: "not_confirmed", aside: diagSelection{Unproven: 1}, log: lines(work, times(5, dbFails), unnamed, work)},
		{name: "ready, failing again after it", mode: "ready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", count: 5, log: lines(work, dbFails, unnamed, work, times(4, dbFails))},
		{name: "unready, repeated", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "recovery_unknown", count: 5, log: lines(work, times(5, dbFails), unnamed, work)},
		{name: "unready, failing again after it", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", count: 5, log: lines(work, dbFails, unnamed, work, times(4, dbFails))},
		{name: "failed previous run", mode: "backoff", result: "selected", cited: []string{"orders-db"}, recovery: "recovery_unknown", log: lines(work, dbFails, unnamed, work)},
		{name: "two dependencies", mode: "unready", result: "ambiguous", cited: []string{"orders-db", "redis-0"}, recovery: "recovery_unknown", log: lines(work, dbFails, redisFails, unnamed, work)},
		{name: "between two dependencies", mode: "unready", result: "ambiguous", cited: []string{"orders-db", "redis-0"}, recovery: "recovery_unknown", log: lines(work, dbFails, unnamed, work, redisFails, work)},
		{name: "a matching recovery", mode: "unready", result: "quiet", reason: "accounted_for", aside: diagSelection{Recovered: 1}, log: lines(work, times(5, dbFails), dbWorks, work)},
		{name: "a recovery that names the host without its port", mode: "unready", result: "insufficient", reason: "not_confirmed", aside: diagSelection{Unproven: 1},
			log: lines(work, times(5, dbFails), "INFO Reconnected to orders-db.data.svc successfully", work)},
	} {
		if tc.result == "insufficient" { // no failure is cited, and none is concluded
			t.Run(tc.name, func(t *testing.T) {
				v, _ := analyzeLines(t, tc.mode, tc.log)
				if s := v.Logs.Selection; s.Result != tc.result || s.Reason != tc.reason || len(s.Cited) > 0 || s.Unproven != 1 {
					t.Fatalf("%+v", s)
				}
			})
			continue
		}
		t.Run(tc.name, tc.check)
	}
}

// What separates failures, where more than one signal speaks.
func TestSelectionInteractions(t *testing.T) {
	work := servedOrders(60)
	const metrics = "ERROR Failed to send metrics to statsd-exporter.obs.svc:9125: connection refused"
	const refusedCharge, refusedRefund = "ERROR Failed to charge card at api.example.com:443: HTTP 503 service unavailable", "ERROR Failed to refund order at api.example.com:443: HTTP 503 service unavailable"
	background := generated(60, func(i int) string {
		if i%3 == 0 {
			return metrics
		}
		return work[i]
	})
	// The collection reads neither work nor an end between the segments.
	idle := func(set map[int]string) []string {
		log := longLog(set)
		for i := range log {
			if strings.Contains(log[i], "batch item") {
				log[i] = strings.ReplaceAll(log[i], "committed", "unchanged")
			}
		}
		return log
	}
	served := idle(map[int]string{100: dbFails, 200: dbFails, 300: dbFails, 48000: metrics})
	copy(served[46000:], work)
	for _, tc := range []selectionCase{
		{name: "a terminal failure in unknown words", mode: "backoff", result: "selected", reason: "terminal", cited: []string{"ledger checksum mismatch", "redis-0"},
			log: lines(starting, times(3, redisFails), "FATAL Aborting: ledger checksum mismatch in segment 12")},
		{name: "a background failure while orders are served", mode: "unready", result: "ambiguous", cited: []string{"save order 77", "metrics"},
			log: lines(work, "ERROR Failed to save order 77 to orders-db.data.svc:5432: constraint violated", background)},
		{name: "a failure that nothing else worked beside", mode: "unready", result: "selected", reason: "persistent", cited: []string{"orders-db", "smtp"}, count: 20,
			log: lines(work, "ERROR Failed to send mail 7 to smtp.example.com:25: rejected", times(20, dbFails))},
		{name: "forwarding telemetry is the work", mode: "unready", result: "selected", reason: "persistent", cited: []string{"collector", "config.ops.svc"}, count: 20,
			log: lines("INFO metrics forwarder ready", "ERROR Failed to refresh configuration from config.ops.svc:8080: timed out", times(20, "ERROR Failed to forward metrics batch to collector.obs.svc:4317: connection refused"))},
		{name: "one status, two operations", mode: "unready", result: "ambiguous", cited: []string{"charge card", "refund order"}, log: lines(refusedCharge, refusedRefund, work)},
		{name: "two ports of one host", mode: "unready", result: "ambiguous", cited: []string{"5432", "6379"},
			log: lines("ERROR Failed to connect to data-0.data.svc:5432: connection refused", "ERROR Failed to connect to data-0.data.svc:6379: connection refused", work)},
		{name: "two partitions, two conditions", mode: "unready", result: "ambiguous", cited: []string{"partition 7", "partition 9"},
			log: lines("ERROR Failed to fetch partition 7 from kafka-0.msg.svc:9092: permission denied", "ERROR Failed to fetch partition 9 from kafka-0.msg.svc:9092: timed out", work)},
		{name: "a wrapper and its cause", mode: "unready", result: "selected", cited: []string{"RefusedException"}, count: 2,
			log: lines("ERROR com.example.RefusedException: orders-db.data.svc:5432 connection refused",
				"ERROR request failed\ncom.example.StoreException: order store unavailable\n    at a.S.get(S.java:1)\nCaused by: com.example.RefusedException: orders-db.data.svc:5432 connection refused\n    at a.C.go(C.java:3)", work)},
		{name: "startup failed before the gap", mode: "unready", result: "selected", reason: "terminal", cited: []string{"client secret expired", "metrics"}, log: idle(map[int]string{300: secretFatal, 48000: metrics})},
		{name: "a missing variable before the gap", mode: "unready", result: "selected", reason: "corroborated", cited: []string{"LEDGER_URL", "metrics"},
			log: idle(map[int]string{300: "ERROR LEDGER_URL environment variable is not set", 48000: metrics})},
		{name: "a dependency before the gap, and nothing worked since", mode: "unready", result: "ambiguous", cited: []string{"orders-db", "metrics"}, recovery: "recovery_unknown",
			log: idle(map[int]string{100: dbFails, 200: dbFails, 300: dbFails, 48000: metrics})},
		{name: "a dependency before the gap, and orders were served since", mode: "unready", result: "selected", cited: []string{"metrics"}, log: served},
		{name: "a run that ended long after", mode: "backoff", result: "selected", cited: []string{"metrics"}, log: idle(map[int]string{300: secretFatal, 48000: metrics})},
	} {
		t.Run(tc.name, tc.check)
	}
}

// Independent failures are told apart whichever is reported first.
func TestSelectionInEitherOrder(t *testing.T) {
	work := servedOrders(60)
	const wrapped = "ERROR request failed\n%s\n    at a.S.get(S.java:1)\nCaused by: %s\n    at a.C.go(C.java:3)"
	for _, tc := range []struct {
		name, mode, one, other string
		result, reason         string
	}{
		{"two ports", "unready", "ERROR Failed to connect to data-0.data.svc:5432: connection refused", "ERROR Failed to connect to data-0.data.svc:6379: connection refused", "ambiguous", ""},
		{"two partitions", "unready", "ERROR Failed to fetch partition 7 from kafka-0.msg.svc:9092: permission denied", "ERROR Failed to fetch partition 9 from kafka-0.msg.svc:9092: timed out", "ambiguous", ""},
		{"two conditions", "unready", "ERROR Failed to connect to orders-db.data.svc:5432: access denied", dbFails, "ambiguous", ""},
		{"two workers, two conditions", "unready", "ERROR [worker-1] Failed to connect to orders-db.data.svc:5432: access denied", "ERROR [worker-2] Failed to connect to orders-db.data.svc:5432: timed out", "ambiguous", ""},
		{"two workers, one failure", "unready", "ERROR [worker-1] Failed to connect to orders-db.data.svc:5432: access denied", "ERROR [worker-2] Failed to connect to orders-db.data.svc:5432: access denied", "selected", "only_candidate"},
		{"one exception type, two peers", "unready", "ERROR java.net.ConnectException: price-api.example.com:443 connection refused",
			fmt.Sprintf(wrapped, "a.StockException: stock unavailable", "java.net.ConnectException: stock-api.example.com:443 connection refused"), "ambiguous", ""},
		{"one wrapper type, two failures", "unready", "ERROR com.example.StoreException: ledger file is corrupt\n    at a.L.read(L.java:9)",
			fmt.Sprintf(wrapped, "com.example.StoreException: order store unavailable", "java.sql.SQLTimeoutException: statement timed out"), "ambiguous", ""},
		{"a wrapper logged alone too", "unready", "ERROR com.example.StoreException: order store unavailable\n    at a.L.read(L.java:9)",
			fmt.Sprintf(wrapped, "com.example.StoreException: order store unavailable", "java.sql.SQLTimeoutException: statement timed out"), "selected", "only_candidate"},
		{"a server beside it did not start", "unready", "ERROR Failed to start metrics-server: port 9100 already in use", dbFails, "ambiguous", ""},
		{"a thread ended and orders were served", "unready", "Exception in thread \"mailer\" java.lang.IllegalStateException: template missing\n\tat a.B.c(B.java:4)", dbFails, "ambiguous", ""},
		{"a terminal failure without a reason", "backoff", redisFails, "FATAL Failed to initialize ledger, aborting", "selected", "terminal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := work
			if tc.mode == "backoff" {
				work = nil // it ended
			}
			var leads []string
			for _, log := range [][]string{lines(tc.one, tc.other, work), lines(tc.other, tc.one, work)} {
				v, d := analyzeLines(t, tc.mode, log)
				s := v.Logs.Selection
				if s.Result != tc.result || s.Reason != tc.reason || tc.result == "ambiguous" && len(s.Cited) != 2 {
					t.Fatalf("%+v, want %s %s", s, tc.result, tc.reason)
				}
				leads = append(leads, strings.ReplaceAll(reportedBy(d, s.Selected), "worker-2", "worker-1"))
			}
			if leads[0] != leads[1] {
				t.Errorf("%q leads, and %q when reversed", leads[0], leads[1])
			}
		})
	}
}

// What a run printed last is said to be that, and not to have ended it.
func TestSelectionOfTheLastOutput(t *testing.T) {
	selectionCase{mode: "backoff", result: "selected", reason: "last_output", cited: []string{"price list missing", "redis-0"},
		log: lines(redisFails, "INFO processed order 7", "price list missing, giving up")}.check(t)
}

// A liveness failure of an earlier run does not lift the bar for a ready one.
func TestSelectionAfterAnEarlierRunFailedLiveness(t *testing.T) {
	for name, tc := range map[string]struct {
		seen   time.Duration // after the run started
		result string
	}{"earlier run": {-30 * time.Second, "quiet"}, "this run": {10 * time.Second, "selected"}} {
		t.Run(name, func(t *testing.T) {
			v, _ := analyzePod(t, "ready", lines(dbFails, servedOrders(60)), func(pod *corev1.Pod) corev1.Event {
				e := podEventFor(pod, "ev-liveness", "Warning", "Unhealthy", "kubelet", "spec.containers{app}", "Liveness probe failed: HTTP probe failed with statuscode: 503", 3, 0)
				at := pod.Status.ContainerStatuses[0].State.Running.StartedAt.Add(tc.seen)
				e.Name, e.FirstTimestamp, e.LastTimestamp = "ev-liveness", metav1.NewTime(at.Add(-time.Minute)), metav1.NewTime(at)
				return e
			})
			if s := v.Logs.Selection; s.Result != tc.result {
				t.Fatalf("%+v, want %s", s, tc.result)
			}
		})
	}
}

// A healthy workload logs failures too. Ready does not make it quiet by
// itself: what keeps failing is surfaced.
func TestSelectionInHealthyWorkloads(t *testing.T) {
	work := servedOrders(60)
	const unnamed = "ERROR Failed to connect to the order store: connection refused"
	for _, tc := range []selectionCase{
		{name: "HS-01 simulated failure", mode: "ready", result: "quiet", reason: "accounted_for", aside: diagSelection{Simulated: 1}, log: lines(work, drillFails, work)},
		{name: "HS-02 real failure after a drill", mode: "unready", result: "selected", cited: []string{"orders-db"}, count: 3, aside: diagSelection{Simulated: 1},
			log: lines(work, drillFails, work, times(3, dbFails))},
		{name: "HS-03 handled exception", mode: "ready", result: "quiet", aside: diagSelection{Handled: 1},
			log: lines(work, "ERROR handled exception: com.example.NotFoundException: order 7 not found", "INFO GET /v1/orders/7 404 3ms", work)},
		{name: "HS-04 zero counters", mode: "ready", result: "quiet", reason: "no_candidate",
			log: generated(40, func(i int) string { return fmt.Sprintf("INFO stats errors=0 failed=0 processed=%d", i) })},
		{name: "HS-05 startup retry recovered", mode: "ready", result: "quiet", reason: "accounted_for", aside: diagSelection{Recovered: 1},
			log: lines(starting, dbFails, dbWorks, "INFO Started OrderService in 9.1 seconds", work)},
		{name: "HS-05 the recovery names nothing", mode: "ready", result: "quiet", reason: "not_confirmed", aside: diagSelection{Unproven: 1},
			log: lines(starting, unnamed, "INFO Connection re-established", "INFO Started OrderService in 9.1 seconds", work)},
		{name: "HS-05 it keeps failing after such a recovery", mode: "ready", result: "selected", cited: []string{"order store"}, count: 5, recovery: "recovery_unknown",
			log: lines(starting, unnamed, "INFO Connection re-established", "INFO Started OrderService in 9.1 seconds", work, times(4, unnamed))},
		{name: "one error in a ready workload", mode: "ready", result: "quiet", reason: "not_confirmed", aside: diagSelection{Unproven: 1}, log: lines(work, dbFails, work)},
	} {
		t.Run(tc.name, tc.check)
	}
}

func TestSelectionPhase(t *testing.T) {
	for _, tc := range []selectionCase{
		{name: "PH-01 hours of orders and no completed start", mode: "backoff", result: "selected", cited: []string{"orders-db"}, phase: "running", log: lines(starting, servedOrders(400), dbFails)},
		{name: "PH-02 the report says so", mode: "backoff", result: "selected", cited: []string{"payments.base-url"}, phase: "startup",
			log: lines(starting, "ERROR Application failed to start: missing property payments.base-url")},
		{name: "PH-03 nothing says", mode: "backoff", result: "selected", cited: []string{"ledger.db"}, phase: "unknown", log: lines("ERROR Failed to open ledger /data/ledger.db: permission denied")},
		{name: "PH-04 cleanup after a failure", mode: "backoff", result: "selected", cited: []string{"orders-db"}, phase: "running", aside: diagSelection{Cleanup: 1},
			log: lines(starting, "INFO Started OrderService in 3.1 seconds", servedOrders(60), dbFails, "INFO shutting down", "ERROR Failed to close session on redis-0.cache.svc:6379: already closed")},
		{name: "IL-01 credential on main", mode: "backoff", result: "selected", cited: []string{"CredentialUnavailableException"}, phase: "startup", aside: diagSelection{Handled: 1},
			log: lines(starting, "WARN [http-3] handled exception: java.util.NoSuchElementException: No value present\n    at com.example.Api.get(Api.java:8)",
				"ERROR [main] Application run failed\ncom.azure.identity.CredentialUnavailableException: Managed identity is not assigned\n    at com.azure.identity.M.get(M.java:3)")},
	} {
		t.Run(tc.name, tc.check)
	}
}

// The failure that decides leads wherever it stands among how many others,
// and what is not presented is counted.
func TestSelectionAmongMany(t *testing.T) {
	for _, n := range []int{8, 9, 500, 5000} {
		for place, at := range map[string]int{"first": 0, "middle": n / 2, "last": n - 1} {
			t.Run(fmt.Sprintf("RP-01 %s of %d", place, n), func(t *testing.T) {
				log := lines(starting, among(n, at, secretFatal))
				selectionCase{mode: "backoff", result: "selected", reason: "terminal", cited: []string{"client secret expired"}, log: log}.check(t)
				v, _ := analyzeLines(t, "backoff", log)
				o := v.Logs.Omissions
				if shown := len(v.Logs.Failures); shown > 8 || n == 9 && o.Failures != 1 || n == 500 && (!o.Exact || o.Failures+shown != n) || n == 5000 && o.Failures == 0 {
					t.Errorf("%d shown, omissions %+v", shown, o)
				}
				// Reports dropped to bound memory were not compared, and the panel says so.
				if notes := strings.Join(selectionNotes(v), " "); strings.Contains(notes, "All of them were considered") != (n > 8 && o.Reports == 0) ||
					strings.Contains(notes, "could not be compared") != (o.Reports > 0) || (n == 5000) != (o.Reports > 0) {
					t.Errorf("omissions %+v, notes %q", o, notes)
				}
			})
		}
	}
	t.Run("RP-02 one recovered", func(t *testing.T) {
		log := among(500, 250, dbFails)
		log[252] = dbWorks
		v, d := analyzeLines(t, "unready", log)
		s := v.Logs.Selection
		if s.Recovered != 1 || s.Result != "ambiguous" || slices.ContainsFunc(s.Cited, func(id string) bool { return strings.Contains(reportedBy(d, id), "orders-db") }) {
			t.Fatalf("%+v", s)
		}
	})
}

// What was not read shows neither a recovery nor that a failure lasted.
func TestSelectionAcrossAGap(t *testing.T) {
	for _, tc := range []struct {
		selectionCase
		limits []string
	}{
		{selectionCase{name: "GAP-01b recovery visible in the tail", mode: "unready", result: "quiet", reason: "accounted_for", aside: diagSelection{Recovered: 1},
			log: longLog(map[int]string{500: dbFails, 15000: dbWorks, 46000: dbWorks})}, []string{limitUnreadInterval, limitUnreadable}},
		{selectionCase{name: "GAP-01c failed again in the tail", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", count: 1, aside: diagSelection{Recovered: 1},
			log: longLog(map[int]string{500: dbFails, 15000: dbWorks, 46000: dbWorks, 48000: dbFails})}, []string{limitUnreadInterval, limitUnreadable}},
		{selectionCase{name: "GAP-02 another dependency recovered", mode: "unready", result: "selected", cited: []string{"redis-0"}, recovery: "recovery_unknown",
			log: longLog(map[int]string{500: redisFails, 46000: dbWorks})}, []string{limitUnreadInterval, limitEndUnread, limitRecoveryUnknown, limitUnreadable}},
		{selectionCase{name: "GAP-03 health checks", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "recovery_unknown",
			log: longLog(map[int]string{500: dbFails, 46000: "INFO GET /actuator/health 200 3ms"})}, []string{limitUnreadInterval, limitEndUnread, limitRecoveryUnknown, limitUnreadable}},
		{selectionCase{name: "GAP-05 of an ended run", mode: "backoff", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", count: 1, aside: diagSelection{Recovered: 1},
			log: longLog(map[int]string{500: dbFails, 46000: dbWorks, 48000: dbFails})}, []string{limitUnreadInterval, limitUnreadable}},
		{selectionCase{name: "repeated in the tail", mode: "unready", result: "selected", cited: []string{"orders-db"}, recovery: "unresolved", count: 3,
			log: longLog(map[int]string{47000: dbFails, 48000: dbFails, 49900: dbFails})}, []string{limitUnreadInterval, limitUnreadable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.check(t)
			v, _ := analyzeLines(t, tc.mode, tc.log)
			if !slices.Equal(v.Logs.Selection.Limits, tc.limits) {
				t.Errorf("limitations %v, want %v", v.Logs.Selection.Limits, tc.limits)
			}
		})
	}
	// GAP-01a: a recovery that was not read changes nothing at all.
	t.Run("GAP-01a unseen recovery", func(t *testing.T) {
		answer := func(set map[int]string) string {
			v, _ := analyzeLines(t, "unready", longLog(set))
			if f := v.Logs.Failures; len(f) != 1 || f[0].Recovery != "recovery_unknown" || v.Logs.Selection.Result != "selected" {
				t.Fatalf("%+v %+v", v.Logs.Selection, f)
			}
			data, err := json.Marshal([]any{v.Logs.Selection, v.Logs.Failures, v.Logs.Omissions, v.Primary, v.Limits, v.Next, selectionNotes(v), v.Logs.Coverage.notes()})
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
		if with, without := answer(map[int]string{500: dbFails, 15000: dbWorks}), answer(map[int]string{500: dbFails}); with != without {
			t.Fatalf("with an unseen recovery\n%s\nwithout\n%s", with, without)
		}
	})
	// GAP-04: the newest lines are read apart from a cut tail, and nothing
	// that both hold is counted twice.
	t.Run("GAP-04 cut tail", func(t *testing.T) {
		log := longLog(map[int]string{500: dbFails, 46000: dbFails})
		for i := 49700; i < 50000; i++ {
			log[i] += strings.Repeat("z", 8000)
		}
		v, _ := analyzeLines(t, "unready", log)
		s, f := v.Logs.Selection, v.Logs.Failures
		if s.Result != "selected" || s.Earlier != 1 || f[len(f)-1].Recovery != "recovery_unknown" || f[len(f)-1].Count != 1 || !slices.Contains(s.Limits, limitEndUnread) {
			t.Fatalf("%+v %+v", s, f)
		}
	})
}

// The response names evidence and counts. It never holds what the failures
// were matched by, nor text of the log outside the reported reason.
func TestSelectionExposesNoLogText(t *testing.T) {
	log := lines(starting, "ERROR Failed to connect to vault-7.sec.svc:8200 with token=hvs.CAESIJx9sentinel77: connection refused", poolWarns, poolWarns, poolWarns, drillFails, dbFails, dbWorks)
	v, _ := analyzeLines(t, "unready", log)
	data, err := json.Marshal([]any{v.Logs.Selection, v.Logs.Failures, v.Logs.Omissions})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"vault", "orders-db", "sentinel", "Hikari", "5432", "exec-1", "chaos"} {
		if strings.Contains(string(data), s) {
			t.Errorf("the selection holds %q: %s", s, data)
		}
	}
	whole, _ := json.Marshal(v)
	if strings.Contains(string(whole), "sentinel77") {
		t.Error("the response holds the token")
	}
}
