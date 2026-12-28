package logsignal

import (
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const (
	expiredSecret = "FATAL Application run failed: client secret expired for identity.example.com: AADSTS7000222"
	storeDown     = "ERROR Failed to connect to orders-db.data.svc:5432: connection refused"
	storeUp       = "INFO Reconnected to orders-db.data.svc:5432 successfully"
)

// auxiliary are n failures of other services, no two about the same peer.
func auxiliary(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = []string{
			fmt.Sprintf("ERROR Failed to export metrics to otel-%d.obs.svc:4317: connection refused", i),
			fmt.Sprintf("ERROR Failed to send trace batch to zipkin-%d.obs.svc:9411: timed out, will retry", i),
			fmt.Sprintf("ERROR Failed to close session on worker-%d.pool.svc:7000: connection reset", i),
		}[i%3]
	}
	return out
}

// expired finds the presented report of an expired credential.
func expired(got Reading) (investigation.Observation, bool) {
	i := slices.IndexFunc(got.Observations, func(o investigation.Observation) bool {
		return o.Detail.Failure.Condition == investigation.ConditionExpired
	})
	if i < 0 {
		return investigation.Observation{}, false
	}
	return got.Observations[i], true
}

// reconcile checks that every report read is in a group or counted, and
// every distinct failure presented or counted.
func reconcile(t *testing.T, got Reading, reports int) {
	t.Helper()
	e, kept, presented := got.Evidence, 0, 0
	for _, g := range e.Groups {
		kept += g.Count
		workers := g.OtherWorkers + g.Unattributed
		for _, w := range g.Workers {
			workers += w.Count
		}
		if workers != g.Count || g.First.Line > g.Last.Line {
			t.Errorf("group %+v", g)
		}
	}
	for _, o := range got.Observations {
		if o.Code == investigation.CodeApplicationFailure {
			presented++
		}
	}
	if e.Reports != reports || kept+e.Omissions.Reports != reports {
		t.Errorf("%d reports: read %d, kept %d, no longer kept %d", reports, e.Reports, kept, e.Omissions.Reports)
	}
	if len(e.Groups) > maxFailureGroups+maxOperations || presented > MaxFailures || !e.Omissions.Exact {
		t.Errorf("%d groups, %d presented, omissions %+v", len(e.Groups), presented, e.Omissions)
	}
}

// The failure that matters is kept, counted and handed on wherever it
// stands among any number of others.
func TestRetentionByPlacement(t *testing.T) {
	for _, n := range []int{8, 9, 32, 33, 64, 65, 500, 512, 513, 5000} {
		for _, at := range []int{0, n / 2, n - 1} {
			t.Run(fmt.Sprintf("%d of %d", at+1, n), func(t *testing.T) {
				lines := auxiliary(n)
				lines[at] = expiredSecret
				r := read("app", investigation.RecencyPrevious)
				r.Ending, r.CollectedAt = EndingFailed, t0.Add(24*time.Hour)
				got := observe(r, lines...)
				reconcile(t, got, n)
				o, ok := expired(got)
				if !ok || !o.EvidenceAt.Equal(t0.Add(secondsOf(at))) {
					t.Fatalf("not handed on: %+v", o)
				}
				i := slices.IndexFunc(got.Evidence.Groups, func(g FailureGroup) bool { return g.Condition == investigation.ConditionExpired })
				if i < 0 || !got.Evidence.Groups[i].Terminal || got.Evidence.Groups[i].First.Line != at+1 || got.Evidence.Groups[i].Observation != o.ID {
					t.Fatalf("not kept: %+v", got.Evidence.Groups)
				}
				if got.Recognized != n || got.Evidence.Omissions.Failures != max(0, n-MaxFailures) || got.Omitted != max(0, n-MaxFailures) {
					t.Fatalf("recognized %d omitted %d %+v", got.Recognized, got.Omitted, got.Evidence.Omissions)
				}
			})
		}
	}
}

// A single failure of a rare kind survives thousands of common ones that
// state a condition, which it does not.
func TestRetentionOfARareKind(t *testing.T) {
	lines := auxiliary(3000)
	lines[1200] = "ERROR Failed to refresh credentials for the billing job"
	got := observe(read("app", investigation.RecencyCurrent), lines...)
	reconcile(t, got, 3000)
	i := slices.IndexFunc(got.Evidence.Groups, func(g FailureGroup) bool { return g.First.Line == 1201 })
	if i < 0 || got.Evidence.Groups[i].Observation == "" {
		t.Fatalf("lost: %+v", got.Evidence.Omissions)
	}
}

// A success about a failed peer is kept with the failure, before or after
// it and however much follows. What it means is not decided here.
func TestRetentionOfRecoveryAndContradiction(t *testing.T) {
	for _, n := range []int{9, 500, 512, 513, 576, 577, 5000} {
		for _, distance := range []int{-2, 2} {
			t.Run(fmt.Sprintf("%d, %+d", n, distance), func(t *testing.T) {
				lines := auxiliary(n)
				at := n / 2
				lines[at], lines[at+distance] = storeDown, storeUp
				got := observe(read("app", investigation.RecencyCurrent), lines...)
				reconcile(t, got, n-1)
				e := got.Evidence
				i := slices.IndexFunc(e.Groups, func(g FailureGroup) bool { return g.First.Line == at+1 })
				if len(e.Successes) != 1 || e.Successes[0].First.Line != at+distance+1 {
					t.Fatalf("successes %+v", e.Successes)
				}
				if i < 0 || !e.Groups[i].Contested || e.Groups[i].Observation == "" {
					t.Fatalf("the failure is not kept beside its success: %+v", e.Omissions)
				}
				if s, g := e.Successes[0], e.Groups[i]; s.Identity != g.Identity || g.Dependency == Unknown || g.Port != 5432 || g.Scope != NotApplicable {
					t.Fatalf("success %+v failure %+v", s.Identity, g.Identity)
				}
			})
		}
	}
	// A success that comes long after its failure was dropped is still kept.
	lines := append([]string{storeDown}, auxiliary(2000)...)
	got := observe(read("app", investigation.RecencyCurrent), append(lines, storeUp)...)
	if len(got.Evidence.Successes) != 1 {
		t.Fatalf("successes %+v", got.Evidence.Successes)
	}
}

// Ordinary successes do not crowd out one about a peer that failed.
func TestSuccessesAreBounded(t *testing.T) {
	lines := []string{storeDown}
	for i := range maxSuccesses + 500 {
		lines = append(lines, fmt.Sprintf("INFO processed order %d", i))
	}
	got := observe(read("app", investigation.RecencyCurrent), append(lines, storeUp)...)
	e := got.Evidence
	if len(e.Successes) != unrelatedSuccesses+1 || e.Omissions.Successes != 500+maxSuccesses-unrelatedSuccesses ||
		e.Successes[len(e.Successes)-1].Dependency != e.Groups[0].Dependency {
		t.Fatalf("%d successes, omissions %+v", len(e.Successes), e.Omissions)
	}
}

// More distinct failures than can be counted make the count a minimum.
func TestOmissionsSayWhenTheyAreNotExact(t *testing.T) {
	g := newFailureGroups(NewIdentities(), newSuccesses())
	for i := range maxDistinct + 1 {
		g.add(failure{kind: investigation.KindException, exception: fmt.Sprintf("E%dException", i), count: 1, first: i, end: i + 1}, "")
	}
	if !g.uncounted || len(g.seen) != maxDistinct || len(g.list) != maxFailureGroups || len(g.patterns) != maxFailureGroups || g.dropped != maxDistinct+1-maxFailureGroups {
		t.Fatalf("seen %d groups %d patterns %d dropped %d", len(g.seen), len(g.list), len(g.patterns), g.dropped)
	}
}

// Reports about many instances are one failure to a reader, and a count
// per instance in the evidence.
func TestInstancesAreCountedApart(t *testing.T) {
	var lines []string
	for i := range 1500 {
		lines = append(lines, fmt.Sprintf("ERROR [w-%d] Failed to publish order %d to kafka-0.msg.svc:9092: timed out", i%12, i%1000))
	}
	got := observe(read("app", investigation.RecencyCurrent), lines...)
	reconcile(t, got, 1500)
	if len(got.Observations) != 1 || got.Observations[0].Detail.Count != 1500 || got.Recognized != 1 || got.Omitted != 0 {
		t.Fatalf("recognized %d omitted %d: %+v", got.Recognized, got.Omitted, got.Observations)
	}
	if len(got.Evidence.Groups) != maxFailureGroups || got.Evidence.Omissions.Reports == 0 {
		t.Fatalf("%d groups, %+v", len(got.Evidence.Groups), got.Evidence.Omissions)
	}
	// One instance: its workers are counted apart, up to a bound.
	lines = lines[:0]
	for i := range 24 {
		lines = append(lines, fmt.Sprintf("ERROR [w-%d] Failed to publish order 7 to kafka-0.msg.svc:9092: timed out", i%12))
	}
	got = observe(read("app", investigation.RecencyCurrent), lines...)
	reconcile(t, got, 24)
	if g := got.Evidence.Groups; len(g) != 1 || len(g[0].Workers) != maxWorkers || g[0].OtherWorkers != 8 || g[0].First.Line != 1 || g[0].Last.Line != 24 {
		t.Fatalf("groups %+v", g)
	}
}

// Repeated warnings compete with an error beside them, and are presented when
// the selection cites them.
func TestRepeatedWarningsAreKeptBesideAnError(t *testing.T) {
	const pool = "WARN [exec-%d] HikariPool-1 - Connection is not available, request timed out after 30000ms (total=10, active=10, idle=0, waiting=2%d)"
	lines := append(times(9, pool), "ERROR [exec-1] c.e.Orders : request failed: com.example.jdbc.CannotGetConnectionException: Failed to obtain Connection")
	got := observe(read("app", investigation.RecencyCurrent), lines...)
	if len(got.Observations) != 2 || !got.Observations[0].Detail.Failure.Blocked || got.Observations[1].Detail.Exception == "" {
		t.Fatalf("presented %+v", got.Observations)
	}
	i := slices.IndexFunc(got.Evidence.Groups, func(g FailureGroup) bool { return g.Withheld })
	if i < 0 || got.Evidence.Groups[i].Count != 9 || !got.Evidence.Groups[i].Warning || got.Evidence.Groups[i].Condition != investigation.ConditionUnavailable ||
		got.Evidence.Groups[i].Observation != got.Observations[0].ID || got.Evidence.Omissions.Warnings != 0 {
		t.Fatalf("evidence %+v", got.Evidence)
	}
}

func requestRecord(op, dep string, status int) string {
	return fmt.Sprintf(`{"level":"error","operation":"%s","dependency":"%s","method":"POST","path":"/x","status":%d,"direction":"outbound","msg":"request failed"}`, op, dep, status)
}

// One failed payment is kept however often another request fails after it.
func TestRequestRetention(t *testing.T) {
	for _, n := range []int{31, 32, 33, 64, 5000} {
		lines := []string{requestRecord("charge_card", "payments", 503)}
		for range n {
			lines = append(lines, requestRecord("send_mail", "mailer", 500))
		}
		got := observe(read("app", investigation.RecencyCurrent), lines...)
		e := got.Evidence
		if first := got.Observations[0]; first.Detail.Operation != "charge_card" || first.ID != "log1.1" || len(got.Observations) != min(n+1, MaxObservations) {
			t.Fatalf("%d: first of %d %+v", n, len(got.Observations), first)
		}
		if len(e.Requests) != 2 || e.Requests[0].Count != 1 || e.Requests[1].Count != n || e.Requests[0].Observation != "log1.1" || e.Requests[1].Last.Line != n+1 {
			t.Fatalf("%d: requests %+v", n, e.Requests)
		}
		if want := max(0, n+1-MaxObservations); got.Omitted != want || e.Omissions.Requests != want || e.Omissions.RequestGroups != 0 || got.Recognized != n+1 {
			t.Fatalf("%d: omitted %d %+v", n, got.Omitted, e.Omissions)
		}
	}
}

// Kinds of request beyond the bound are counted, and requests that differ
// only by route displace each other before anything else.
func TestRequestKindsAreBounded(t *testing.T) {
	g := newRequestGroups()
	add := func(line int, operation, path string) {
		g.add(loggedFailure{investigation.Observation{Code: investigation.CodeRequestFailed, Status: 503,
			Detail: investigation.Detail{Operation: operation, Path: path}}, line})
	}
	add(0, "charge_card", "")
	for i := range 2000 {
		add(i+1, "list_items", fmt.Sprintf("/items/%d", i))
	}
	records := g.dropped
	for _, k := range g.kinds {
		records += k.count
	}
	first := g.candidates()[0]
	if len(g.kinds) != maxRequestGroups || records != 2001 || g.records != 2001 || first.o.Detail.Operation != "charge_card" {
		t.Fatalf("%d kinds, %d of %d records, first %+v", len(g.kinds), records, g.records, first.o.Detail)
	}
	for i := range 2000 {
		add(i+3000, fmt.Sprintf("op_%d", i), "")
	}
	if len(g.kinds) != maxRequestGroups || len(g.family) > maxRequestGroups {
		t.Fatalf("%d kinds in %d families", len(g.kinds), len(g.family))
	}
}

func TestBound(t *testing.T) {
	obs := make([]investigation.Observation, 10)
	for i := range obs {
		obs[i].Status, obs[i].ID = i, strconv.Itoa(i)
	}
	kept := func(obs []investigation.Observation) (out []int) {
		for _, o := range obs {
			out = append(out, o.Status)
		}
		return out
	}
	for _, tc := range []struct {
		cited []string
		keep  int
		want  []int
	}{{nil, 10, []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}}, {nil, 3, []int{7, 8, 9}}, {[]string{"0", "1"}, 5, []int{0, 1, 7, 8, 9}}, {[]string{"0", "1", "2", "3"}, 2, []int{0, 1}}, {nil, 0, nil}} {
		if got := kept(Bound(obs, tc.cited, tc.keep)); !slices.Equal(got, tc.want) {
			t.Errorf("cited %v keep %d: %v, want %v", tc.cited, tc.keep, got, tc.want)
		}
	}
	// A failure and the latest token rejection outlast newer requests; one
	// that was recovered from does not.
	obs[1] = investigation.Observation{Code: investigation.CodeApplicationFailure, Status: 1}
	obs[2] = investigation.Observation{Code: investigation.CodeApplicationFailure, Status: 2,
		Detail: investigation.Detail{Failure: investigation.FailureDetail{Disposition: investigation.DispositionRecovered}}}
	obs[3] = investigation.Observation{Code: investigation.CodeRequestFailed, Status: 401, Detail: investigation.Detail{Operation: TokenOperation}}
	for i := 4; i < 10; i++ {
		obs[i] = investigation.Observation{Code: investigation.CodeRequestFailed, Status: 503}
	}
	if got := kept(Bound(obs, nil, 3)); !slices.Equal(got, []int{1, 401, 503}) {
		t.Errorf("kept %v", got)
	}
}
