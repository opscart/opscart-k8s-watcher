package logsignal

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

func secondsOf(n int) time.Duration { return time.Duration(n) * time.Second }

func TestAddress(t *testing.T) {
	for text, want := range map[string]string{
		"Failed to connect to broker kafka-0:9092: refused":       "kafka-0:9092",
		"lost bus.example.com:5671":                               "bus.example.com:5671",
		"cannot open amqp://bus.example.com:5671/north":           "bus.example.com:5671",
		"dial tcp 10.6.0.2:6432: refused":                         "10.6.0.2:6432",
		"peer 2 (signal-mast/10.9.8.7:5555) is gone":              "signal-mast:5555",
		"connected to redis:6379":                                 "redis:6379",
		"at 10:00:05 the run ended":                               "",
		"thrown at Ledger.java:118":                               "",
		"status:500 count:12":                                     "",
		"Failed to open ledger 7":                                 "",
		"ratio 3:45, then db.example.com:5432x, then a.example:1": "",
	} {
		host, port := address(text)
		if got := fmt.Sprintf("%s:%d", host, port); got != want && !(host == "" && want == "") {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

func TestScope(t *testing.T) {
	n := NewIdentities()
	of := func(text string) uint64 { return n.scope([]string{text}) }
	for _, same := range [][2]string{
		{"Failed to open ledger partition 7: denied", "Opened ledger partition 7 successfully"},
		{"publish of order 77 to kafka-0:9092 timed out", "timed out, order=77"},
		{"cannot open /data/7/ledger.db", "opened /data/7/ledger.db"},
		{"queue 'audit' is locked", `queue "audit" is locked`},
		{"order 7 of batch 9", "batch 9, order 7, order 7"},
	} {
		if a, b := of(same[0]), of(same[1]); a != b || a == uint64(Unknown) {
			t.Errorf("%q and %q differ, or name nothing", same[0], same[1])
		}
	}
	for _, other := range [][2]string{
		{"ledger partition 7", "ledger partition 3"}, {"partition 7", "order 7"}, {"order aB1", "order Ab1"}, {"/data/1/a.db", "/data/2/a.db"},
	} {
		if of(other[0]) == of(other[1]) {
			t.Errorf("%q and %q are one instance", other[0], other[1])
		}
	}
	for _, none := range []string{"Connection is not available, request timed out after 30000ms (total=10, active=10, waiting=24)",
		"connection refused", "failed to connect to kafka-0:9092", "gave up after attempt 5", "used 97% of 512MiB", "status 503"} {
		if of(none) != uint64(Unknown) {
			t.Errorf("%q names an instance", none)
		}
	}
}

// groupsOf are the evidence groups of records of one verified run.
func groupsOf(records ...string) []FailureGroup {
	r := read("app", investigation.RecencyCurrent)
	r.Target.PodUID, r.Target.Run.ContainerID = "uid-1", "containerd://run-1"
	return observe(r, records...).Evidence.Groups
}

// Failures that differ in peer, port, operation, instance, condition or
// exception stay apart, and an error code they share does not join them.
func TestIdentitySeparation(t *testing.T) {
	const base = "ERROR Failed to connect to broker kafka-0:9092: connection refused"
	for name, pair := range map[string][2]string{
		"peer":       {base, "ERROR Failed to connect to broker kafka-1:9092: connection refused"},
		"port":       {base, "ERROR Failed to connect to broker kafka-0:9093: connection refused"},
		"port given": {base, "ERROR Failed to connect to broker kafka-0.msg.svc: connection refused"},
		"operation":  {"ERROR Failed to publish order 7 to kafka-0:9092: timed out", "ERROR Failed to fetch order 7 from kafka-0:9092: timed out"},
		"instance":   {"ERROR Failed to open ledger partition 7: permission denied", "ERROR Failed to open ledger partition 3: permission denied"},
		"condition":  {base, "ERROR Failed to connect to broker kafka-0:9092: timed out"},
		"code, two peers": {"ERROR [w1] request failed: com.example.DbException: ORA-12514 listener refused at orders-db.data.svc:1521",
			"ERROR [w2] request failed: com.example.DbException: ORA-12514 listener refused at ledger-db.data.svc:1521"},
		"code, one worker": {"ERROR [w1] request failed: com.example.DbException: ORA-12514 listener refused at orders-db.data.svc:1521",
			"ERROR [w1] request failed: com.example.DbException: ORA-12514 listener refused at ledger-db.data.svc:1521"},
		"code, unknown peer": {"ERROR [w1] request failed: com.example.DbException: ORA-12514 listener refused",
			"ERROR [w2] sync failed: com.example.StoreException: ORA-12514 listener refused at ledger-db.data.svc:1521"},
	} {
		if g := groupsOf(pair[0], pair[1]); len(g) != 2 || g[0].Pattern == g[1].Pattern && name != "instance" {
			t.Errorf("%s: %+v", name, g)
		}
	}
	if g := groupsOf(base, base, base); len(g) != 1 || g[0].Count != 3 {
		t.Errorf("repeats: %+v", g)
	}
	// A library and its caller log one failure: presented once, and the
	// evidence still says that only one of them names the peer.
	r := read("app", investigation.RecencyCurrent)
	got := observe(r, "ERROR [w-1] c.e.Client : exchange failed: com.example.ExchangeException: QXP4417: The signing pair is retired.",
		"ERROR [w-1] c.e.Caller : getToken() failed for [https://settings.example.test/x]: QXP4417: The signing pair is retired.")
	if g := got.Evidence.Groups; len(got.Observations) != 1 || got.Observations[0].Detail.Count != 2 || len(g) != 2 || g[0].Dependency != Unknown || g[1].Dependency == Unknown {
		t.Errorf("restated: %+v", g)
	}
}

// What a record does not say is unknown, which differs from a part the
// operation does not have, and an unconfirmed run is no execution.
func TestUnknownIdentity(t *testing.T) {
	g := groupsOf("ERROR Failed to connect to broker kafka-0:9092: connection refused", "ERROR Failed to publish invoice: timed out")
	if len(g) != 2 || g[0].Execution == Unknown || g[0].Scope != NotApplicable || g[1].Scope != Unknown || g[1].Dependency != Unknown || g[1].Port != 0 {
		t.Fatalf("%+v", g)
	}
	r := read("app", investigation.RecencyCurrent)
	r.Target.Run.ContainerID = ""
	if g := observe(r, storeDown).Evidence.Groups; g[0].Execution != Unknown {
		t.Fatalf("an unconfirmed run became an execution: %+v", g)
	}
}

// Reads of one run that share Identities can be compared; reads of two runs
// never have the same identity.
func TestIdentitiesAcrossReads(t *testing.T) {
	names := NewIdentities()
	in := func(run string, record string) Reading {
		r := read("app", investigation.RecencyCurrent)
		r.Target.PodUID, r.Target.Run.ContainerID, r.Identities = "uid-1", run, names
		return observe(r, record)
	}
	down, up, other := in("run-1", storeDown).Evidence.Groups[0], in("run-1", storeUp).Evidence.Successes[0], in("run-2", storeUp).Evidence.Successes[0]
	if down.Identity != up.Identity || down.Identity == other.Identity || down.Dependency != other.Dependency {
		t.Fatalf("%+v %+v %+v", down.Identity, up.Identity, other.Identity)
	}
}

// Evidence holds no text of the log, whatever part of a record a value was
// read from, and never serializes with a reading.
func TestEvidencePrivacy(t *testing.T) {
	const value = "Zk4walrus73q"
	var lines []string
	for _, l := range []string{
		"ERROR [%s] Failed to connect to %s.example.com:5432: connection refused",
		"ERROR Failed to open ledger %s: permission denied", "ERROR Failed to open '%s': token=%s expired",
		"ERROR Failed to publish order=%s to amqp://user:%s@bus.example.com:5671: timed out",
		"INFO [%s] Reconnected to %s.example.com:5432 successfully", "INFO processed order %s1", "INFO published '%s' to kafka-0:9092",
		"WARN cannot connect to host-%s:8443: connection refused", "WARN cannot connect to host-%s:8443: connection refused",
		"WARN cannot connect to host-%s:8443: connection refused", "ERROR com.example.%sException: %s7 is closed",
		`{"level":"error","operation":"x","dependency":"d","method":"GET","path":"/%s","status":500,"direction":"outbound","msg":"%s"}`,
	} {
		lines = append(lines, strings.ReplaceAll(l, "%s", value))
	}
	got := observe(read("app", investigation.RecencyCurrent), lines...)
	if len(got.Evidence.Groups) < 5 || len(got.Evidence.Successes) != 3 || len(got.Evidence.Requests) != 1 {
		t.Fatalf("%d groups %d successes %d requests", len(got.Evidence.Groups), len(got.Evidence.Successes), len(got.Evidence.Requests))
	}
	if dump := fmt.Sprintf("%+v", *got.Evidence); strings.Contains(strings.ToLower(dump), "walrus") || strings.Contains(dump, "example") {
		t.Fatalf("evidence holds log text: %s", dump)
	}
	data, err := json.Marshal(got)
	if err != nil || strings.Contains(string(data), "Evidence\":{") || strings.Contains(string(data), "Omissions") {
		t.Fatalf("serialized %s err %v", data, err)
	}
}

// countdown is a context that is done after n checks.
type countdown struct {
	context.Context
	left int
}

func (c *countdown) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// Wherever the time runs out, nothing of the read is returned.
func TestObserveStopsAnywhere(t *testing.T) {
	lines := append(auxiliary(20), "INFO starting", storeUp, "WARN cannot connect to buoy-map:8443: timed out", "last words: the roster is unsigned")
	data := []byte(stampAll(lines))
	r := read("app", investigation.RecencyPrevious)
	r.Ending = EndingFailed
	for n := 0; ; n++ {
		ctx := &countdown{context.Background(), n}
		got, err := ObserveContext(ctx, data, r)
		if err == nil {
			if n < 3*len(lines) || len(got.Observations) == 0 {
				t.Fatalf("complete after %d checks with %d observations", n, len(got.Observations))
			}
			break
		}
		if got.Lines != 0 || got.Observations != nil || got.Evidence != nil || got.Recognized != 0 || got.Output.Text != "" {
			t.Fatalf("after %d checks: %+v", n, got)
		}
	}
}
