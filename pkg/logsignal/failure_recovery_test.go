package logsignal

import (
	"context"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const (
	recovered  = investigation.RecoveryRecovered
	unresolved = investigation.RecoveryUnresolved
	unknown    = investigation.RecoveryUnknown
)

// examineAll examines the segments of one log and relates them.
func examineAll(t *testing.T, ended bool, segments ...[]string) []investigation.FailureCandidate {
	t.Helper()
	names := NewIdentities()
	var reads []*Examination
	for i, lines := range segments {
		r := read("app", investigation.RecencyCurrent)
		r.Target.Run.ContainerID, r.Identities, r.Truncated = "containerd://app-1", names, i < len(segments)-1
		data := strings.Join(lines, "\n") + "\n"
		if r.Truncated {
			data += " " // a record that was not read follows
		}
		e, err := Examine(context.Background(), []byte(data), r)
		if err != nil {
			t.Fatal(err)
		}
		reads = append(reads, e)
	}
	Relate(reads, ended)
	var out []investigation.FailureCandidate
	for i, e := range reads {
		out = append(out, e.Candidates(i)...)
	}
	return out
}

func TestRecoveryNeedsTheSameIdentity(t *testing.T) {
	const fails = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused"
	for name, tc := range map[string]struct {
		failure, later string
		state          investigation.RecoveryState
		open           bool
	}{
		"same":                       {fails, "INFO Reconnected to redis-0.cache.svc:6379 successfully", recovered, false},
		"nothing later":              {fails, "INFO tick", unresolved, true},
		"another host":               {fails, "INFO Reconnected to redis-1.cache.svc:6379 successfully", unresolved, true},
		"another port":               {fails, "INFO Reconnected to redis-0.cache.svc:6380 successfully", unresolved, true},
		"the success has no port":    {fails, "INFO Reconnected to redis-0.cache.svc successfully", unknown, false},
		"the failure has no port":    {"ERROR Failed to connect to redis-0.cache.svc: connection refused", "INFO Reconnected to redis-0.cache.svc:6379 successfully", unknown, false},
		"neither has a port":         {"ERROR Failed to connect to redis-0.cache.svc: connection refused", "INFO Reconnected to redis-0.cache.svc successfully", unknown, false},
		"another operation":          {"ERROR Failed to publish order 7 to kafka-0.msg.svc:9092: timed out", "INFO Reconnected to kafka-0.msg.svc:9092 successfully", unresolved, true},
		"another instance":           {"ERROR Failed to open ledger partition 7: permission denied", "INFO Ledger partition 3 recovered", unknown, true},
		"names nothing":              {fails, "INFO connection re-established", unknown, false},
		"neither names anything":     {"ERROR Failed to connect: connection refused", "INFO connection re-established", unknown, false},
		"only a word in common":      {"ERROR Failed to connect to the inventory database: connection refused", "INFO inventory report restored", unknown, false},
		"traffic":                    {fails, "INFO GET /v1/orders/7 200 5ms", unresolved, true},
		"a check of the application": {fails, "INFO GET /actuator/health 200 3ms", unresolved, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := examineAll(t, true, []string{tc.failure, tc.later})
			if len(got) != 1 || got[0].Recovery != tc.state || got[0].Open != tc.open {
				t.Fatalf("%+v, want %s open %v", got, tc.state, tc.open)
			}
		})
	}
}

// A success counts only after the failure's last report, and a failure about
// several instances only when each of them recovered.
func TestRecoveryFollowsTheLastReport(t *testing.T) {
	const fails, works = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused", "INFO Reconnected to redis-0.cache.svc:6379 successfully"
	if got := examineAll(t, true, []string{fails, works, fails}); len(got) != 1 || got[0].Count != 2 || got[0].Recovery != unresolved {
		t.Errorf("failed again: %+v", got)
	}
	if got := examineAll(t, true, []string{works, fails}); got[0].Recovery != unresolved {
		t.Errorf("success before: %+v", got)
	}
	const part = "ERROR Failed to publish order %d to kafka-0.msg.svc:9092: timed out"
	const done = "INFO order %d published to kafka-0.msg.svc:9092 successfully"
	line := func(format, n string) string { return strings.Replace(format, "%d", n, 1) }
	if got := examineAll(t, true, []string{line(part, "7"), line(part, "8"), line(done, "7")}); len(got) != 1 || got[0].Recovery == recovered {
		t.Errorf("one of two: %+v", got)
	}
}

// Beyond an unread interval a success still follows the failure. The interval
// itself shows neither a recovery nor its absence.
func TestRecoveryAcrossSegments(t *testing.T) {
	const fails, works = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused", "INFO Reconnected to redis-0.cache.svc:6379 successfully"
	for name, tc := range map[string]struct {
		ended    bool
		segments [][]string
		want     []investigation.RecoveryState
	}{
		"recovery after it":        {true, [][]string{{fails}, {"INFO tick", works}}, []investigation.RecoveryState{recovered}},
		"nothing after it":         {true, [][]string{{fails}, {"INFO tick"}}, []investigation.RecoveryState{unknown}},
		"recovery before it only":  {true, [][]string{{works}, {fails}}, []investigation.RecoveryState{unresolved}},
		"failed again":             {true, [][]string{{fails}, {works, fails}}, []investigation.RecoveryState{recovered, unresolved}},
		"on both sides":            {true, [][]string{{fails}, {fails}}, []investigation.RecoveryState{unknown, unresolved}},
		"the log's end not read":   {false, [][]string{{fails, "INFO tick"}}, []investigation.RecoveryState{unknown}},
		"recovered, end not read":  {false, [][]string{{fails, works}}, []investigation.RecoveryState{recovered}},
		"three segments, the last": {true, [][]string{{fails}, {"INFO tick"}, {works}}, []investigation.RecoveryState{recovered}},
	} {
		t.Run(name, func(t *testing.T) {
			got := examineAll(t, tc.ended, tc.segments...)
			if len(got) != len(tc.want) {
				t.Fatalf("%+v", got)
			}
			for i, want := range tc.want {
				if got[i].Recovery != want {
					t.Errorf("%d is %s, want %s", i, got[i].Recovery, want)
				}
			}
		})
	}
}

// A record that could not be read may hold the recovery.
func TestUnreadRecordLeavesRecoveryUnknown(t *testing.T) {
	const fails = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused"
	long := "INFO " + strings.Repeat("x", MaxRecord)
	if got := examineAll(t, true, []string{long, fails}); got[0].Recovery != unresolved {
		t.Errorf("before it: %+v", got)
	}
	if got := examineAll(t, true, []string{fails, long}); got[0].Recovery != unknown {
		t.Errorf("after it: %+v", got)
	}
}

func TestBlockedWork(t *testing.T) {
	for line, want := range map[string]bool{
		"ERROR Failed to acquire connection from pool: timed out after 30000ms":                        true,
		"ERROR Unable to obtain lock on ledger: timed out":                                             true,
		"ERROR request rejected: queue is full (active=8, waiting=24)":                                 true,
		"ERROR request rejected: 24 threads waiting":                                                   true,
		"ERROR request rejected: queue is full (active=8, waiting=0)":                                  false,
		"ERROR Failed to acquire lease on shard: permission denied":                                    false,
		"ERROR Failed to send metrics to statsd-exporter:9125: connection refused":                     false,
		"ERROR Failed to forward metrics batch to collector.obs.svc:4317: timed out, will retry later": false,
	} {
		got := examineAll(t, true, []string{line})
		if len(got) != 1 || got[0].Blocked != want {
			t.Errorf("%s: %+v, want blocked %v", line, got, want)
		}
	}
}

// Who connected matters only where another worker's connection does not show
// that the failed one would succeed.
func TestRecoveryByAnotherWorker(t *testing.T) {
	line := func(level, worker, text string) string { return level + " [" + worker + "] " + text }
	const refused, denied = "Failed to connect to orders-db.data.svc:5432: connection refused", "Failed to connect to orders-db.data.svc:5432: access denied"
	const works = "Connection to orders-db.data.svc:5432 established"
	const order, done = "Failed to publish order 7 to kafka-0.msg.svc:9092: timed out", "published order 7 to kafka-0.msg.svc:9092"
	for name, tc := range map[string]struct {
		log   []string
		state investigation.RecoveryState
	}{
		"the endpoint accepts again":           {[]string{line("ERROR", "w1", refused), line("INFO", "w2", works)}, recovered},
		"it accepted others all along":         {[]string{line("ERROR", "w1", refused), line("INFO", "w2", works), line("ERROR", "w1", refused), line("INFO", "w2", works)}, unknown},
		"until the worker itself connects":     {[]string{line("ERROR", "w1", refused), line("INFO", "w2", works), line("ERROR", "w1", refused), line("INFO", "w1", works), line("INFO", "w2", works)}, recovered},
		"two outages of a pool":                {[]string{line("ERROR", "w1", refused), line("INFO", "w2", works), line("ERROR", "w3", refused), line("INFO", "w4", works)}, recovered},
		"a rejected credential":                {[]string{line("ERROR", "w1", denied), line("INFO", "w2", works)}, unknown},
		"the rejected worker connects":         {[]string{line("ERROR", "w1", denied), line("INFO", "w1", works)}, recovered},
		"one of two rejected workers connects": {[]string{line("ERROR", "w1", denied), line("ERROR", "w2", denied), line("INFO", "w2", works)}, unknown},
		"nobody says who connected":            {[]string{line("ERROR", "w1", denied), "INFO " + works}, recovered},
		"a thread that ended":                  {[]string{"Exception in thread \"w1\" java.net.ConnectException: " + refused, "\tat a.B.c(B.java:4)", line("INFO", "w2", works)}, unknown},
		"another worker finishes the order":    {[]string{line("ERROR", "w1", order), line("INFO", "w2", done)}, recovered},
		"a pool that names no endpoint":        {[]string{line("ERROR", "w1", "Failed to acquire connection from pool: timed out after 30000ms"), line("INFO", "w2", "acquired connection from pool")}, unknown},
		"it finishes another order":            {[]string{line("ERROR", "w1", order), line("INFO", "w2", strings.Replace(done, "7", "8", 1))}, unresolved},
	} {
		t.Run(name, func(t *testing.T) {
			got := examineAll(t, true, tc.log)
			if len(got) != 1 || got[0].Recovery != tc.state {
				t.Fatalf("%+v, want %s", got, tc.state)
			}
			if tc.state == unknown && got[0].Near {
				t.Error("another worker's connection keeps the failure from leading")
			}
		})
	}
}

// A recovery without an address leaves the state unknown. Only one that calls
// the thing by the failure's own words is about that failure.
func TestRecoveryWithoutAnAddress(t *testing.T) {
	for later, near := range map[string]bool{
		"INFO connection re-established":               false,
		"INFO Reconnected successfully":                false,
		"INFO Order broker connection re-established":  true,
		"INFO broker reconnected after 2 attempts":     true,
		"INFO Session cache connection re-established": false,
		"INFO order report restored":                   false,
		`level=info msg="broker reconnected"`:          true,
	} {
		got := examineAll(t, true, []string{"ERROR Failed to connect to the OrderBroker: connection refused", later})
		if len(got) != 1 || got[0].Recovery != unknown || got[0].Open || got[0].Near != near {
			t.Errorf("%s: %+v, want near %v", later, got, near)
		}
	}
}

// A failure of which one instance recovered is shown by one that did not.
func TestPartialRecoveryShowsWhatStillFails(t *testing.T) {
	r := read("app", investigation.RecencyCurrent)
	r.Ending = EndingUnready
	out := Observe([]byte(strings.Join([]string{"ERROR Failed to publish order 7 to kafka-0.msg.svc:9092: timed out", "ERROR Failed to publish order 9 to kafka-0.msg.svc:9092: timed out",
		"ERROR Failed to publish order 7 to kafka-0.msg.svc:9092: timed out", "INFO published order 7 to kafka-0.msg.svc:9092"}, "\n")+"\n"), r)
	if len(out.Observations) != 1 {
		t.Fatalf("%+v", out.Observations)
	}
	if d := out.Observations[0].Detail; d.Count != 1 || !strings.Contains(d.Failure.Reported.Text, "order 9") || d.Failure.Recovery != unresolved {
		t.Fatalf("%+v", d)
	}
}

// Operations that no list of verbs knows are still told apart.
func TestOperationsStayApart(t *testing.T) {
	const failed = "ERROR Failed to %s at api.example.com:443: HTTP 503 service unavailable"
	line := func(what string) string { return strings.Replace(failed, "%s", what, 1) }
	for name, tc := range map[string]struct {
		log  []string
		want int
	}{
		"two operations":     {[]string{line("charge card"), line("refund order")}, 2},
		"one, twice":         {[]string{line("charge card"), line("charge card")}, 1},
		"one of two tenants": {[]string{line("charge tenant-7"), line("charge tenant-8")}, 1},
		"one exception, two operations": {[]string{"ERROR Failed to reindex catalog: java.sql.SQLTimeoutException: statement timed out",
			"ERROR Failed to charge card: java.sql.SQLTimeoutException: statement timed out"}, 2},
	} {
		if got := examineAll(t, true, tc.log); len(got) != tc.want {
			t.Errorf("%s: %d failures, want %d: %+v", name, len(got), tc.want, got)
		}
	}
}

// A success of another execution neither recovers nor contradicts a failure,
// and leaves nothing about it open. One whose execution is not known may be of
// this one: it leaves the recovery open and shows none.
func TestRecoveryOfAnotherExecution(t *testing.T) {
	id := Identity{Execution: 2, Dependency: 3, Port: 5432, Operation: 4, Scope: NotApplicable}
	const last = 5
	for name, tc := range map[string]struct {
		execution, of Ref
		later         bool
		want          outcome
	}{
		"its own":                    {2, 2, false, outcome{state: recovered}},
		"its own, later":             {2, 2, true, outcome{state: recovered}},
		"another":                    {9, 2, false, outcome{state: unresolved, open: true}},
		"another, later":             {9, 2, true, outcome{state: unknown, open: true}},
		"not known, later":           {Unknown, 2, true, outcome{state: unknown}},
		"the failure's is not known": {9, Unknown, true, outcome{state: unknown}},
	} {
		t.Run(name, func(t *testing.T) {
			f, s := id, id
			f.Execution, s.Execution = tc.of, tc.execution
			own, later := recoveryEvidence{unread: -1}, []recoveryEvidence(nil)
			e := recoveryEvidence{unread: -1, successes: []laterSuccess{{Success: Success{Identity: s, Last: RecordRef{Line: last + 1}}}}}
			if tc.later {
				later = append(later, e)
			} else {
				own = e
			}
			if got := outcomeOf(f, attempter{}, last, own, later, true); got != tc.want {
				t.Fatalf("%+v, want %+v", got, tc.want)
			}
		})
	}
}

// Work of another execution does not show that this one went on.
func TestAnotherExecutionDoesNotContinueIt(t *testing.T) {
	const fails, works = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused", "INFO processed order 7"
	for _, container := range []string{"containerd://app-1", "containerd://app-2"} {
		names := NewIdentities()
		var reads []*Examination
		for i, line := range []string{fails, works} {
			r := read("app", investigation.RecencyCurrent)
			r.Target.PodUID, r.Identities, r.Target.Run.ContainerID = "uid-1", names, []string{"containerd://app-1", container}[i]
			e, err := Examine(context.Background(), []byte(line+"\n"), r)
			if err != nil {
				t.Fatal(err)
			}
			reads = append(reads, e)
		}
		Relate(reads, true)
		if got := reads[0].Candidates(0); len(got) != 1 || got[0].Continued != (container == "containerd://app-1") {
			t.Errorf("%s: %+v", container, got)
		}
	}
}
