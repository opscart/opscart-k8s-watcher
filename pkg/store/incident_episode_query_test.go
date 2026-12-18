package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Cost of the episode lookup: index use is a regression test, latency and
// allocations a benchmark over a large synthetic history.

func episodeQueryPlan(t testing.TB, s *SQLiteStore) []string {
	t.Helper()
	aliases := fingerprintAliases(episodeIncident().Fingerprint)
	args := []any{epCluster}
	for _, a := range aliases {
		args = append(args, a)
	}
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+fmt.Sprintf(episodeQuery, placeholders(len(aliases))), args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	return plan
}

// Every base table is reached through an index; the only scans are over the
// candidates' own lifecycle rows produced by the window function.
func TestActiveEpisodeQueryUsesIndexes(t *testing.T) {
	s := openTestStore(t)
	detectEpisode(t, s, epCluster, episodeIncident())
	plan := episodeQueryPlan(t, s)
	joined := strings.Join(plan, "\n")
	for _, want := range []string{"idx_inc_fp", "idx_incident_events_incident", "idx_cs"} {
		if !strings.Contains(joined, want) {
			t.Errorf("plan does not use %s:\n%s", want, joined)
		}
	}
	for _, line := range plan {
		for _, table := range []string{"incidents", "incident_events", "cluster_snapshots", "i", "e", "s"} {
			if line == "SCAN "+table || strings.HasPrefix(line, "SCAN "+table+" ") {
				t.Errorf("plan scans %s:\n%s", table, joined)
			}
		}
	}
}

// seedEpisodeHistory stores a large synthetic history in one transaction:
// clusters of unrelated incidents with short journals, one incident with
// reopens genuine reopen cycles and many updates, a typical one with 50
// reopens and 500 updates, one without reopens, and a snapshot per scan
// minute. Times follow the writer's order.
func seedEpisodeHistory(b *testing.B, s *SQLiteStore, reopens int) {
	b.Helper()
	const (
		clusters    = 3
		incidents   = 10_000
		updates     = 20_000
		snapshotsA  = 150_000
		snapshotsBC = 10_000
	)
	tx, err := s.db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	inc, err := tx.Prepare(`INSERT INTO incidents (fingerprint, cluster, namespace, resource, issue_type,
		severity, first_seen, last_seen, status, last_scan_id) VALUES (?, ?, 'shop', ?, ?, 'high', ?, ?, 'active', 's')`)
	if err != nil {
		b.Fatal(err)
	}
	ev, err := tx.Prepare(`INSERT INTO incident_events (incident_id, scan_id, occurred_at, event_type, event_reason)
		VALUES (?, 's', ?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	snap, err := tx.Prepare(`INSERT INTO cluster_snapshots (scan_id, cluster, scanned_at, incident_score,
		critical_count, warning_count, security_score, waste_count, monthly_cost) VALUES ('s', ?, ?, 0, 0, 0, 0, 0, 0)`)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now().Unix()
	base := now - 200*24*3600
	addIncident := func(cluster, fingerprint, issue string, first int64) int64 {
		res, err := inc.Exec(fingerprint, cluster, fingerprint, issue, first, now)
		if err != nil {
			b.Fatal(err)
		}
		id, _ := res.LastInsertId()
		if _, err := ev.Exec(id, first, "DETECTED", "Detected"); err != nil {
			b.Fatal(err)
		}
		return id
	}
	for c := range clusters {
		cluster := fmt.Sprintf("bench-%c", 'a'+c)
		for i := range incidents {
			id := addIncident(cluster, fmt.Sprintf("shop/Workload/svc-%d/crash_loop", i), IssueCrashLoop, base+int64(i))
			for u := range 3 {
				if _, err := ev.Exec(id, base+int64(i)+int64(u+1)*60, "UPDATED", "SeverityChanged"); err != nil {
					b.Fatal(err)
				}
			}
		}
		n := snapshotsBC
		if c == 0 {
			n = snapshotsA
		}
		for k := range n {
			if _, err := snap.Exec(cluster, base-60+int64(k)*60); err != nil {
				b.Fatal(err)
			}
		}
	}
	addIncident("bench-a", "shop/Workload/quiet/probe_failure", IssueProbeFailure, base+30)
	journal := func(fingerprint string, reopens, updates int) {
		id := addIncident("bench-a", fingerprint, IssueProbeFailure, base)
		for k := range reopens {
			at := base + 1000 + int64(k)*600
			if _, err := ev.Exec(id, at, "RESOLVED", "Resolved"); err != nil {
				b.Fatal(err)
			}
			if _, err := ev.Exec(id, at+300, "REOPENED", "Reopened"); err != nil {
				b.Fatal(err)
			}
		}
		for u := range updates {
			if _, err := ev.Exec(id, base+10+int64(u)*5, "UPDATED", "RestartMilestone"); err != nil {
				b.Fatal(err)
			}
		}
	}
	journal(episodeIncident().Fingerprint, reopens, updates)
	journal("shop/Workload/typical/probe_failure", 50, 500)
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
}

func BenchmarkActiveEpisode(b *testing.B) {
	s, err := OpenSQLite(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	const reopens = 5_000
	seedEpisodeHistory(b, s, reopens)
	cases := []struct {
		name, fingerprint string
		reopens           int
		err               error
	}{
		{"large history", episodeIncident().Fingerprint, reopens, nil},
		{"typical history", "shop/Workload/typical/probe_failure", 50, nil},
		{"no reopens", "shop/Workload/quiet/probe_failure", 0, nil},
		{"absent", "shop/Workload/missing/probe_failure", 0, ErrNoActiveEpisode},
	}
	for _, c := range cases {
		e, err := s.ActiveEpisode("bench-a", c.fingerprint)
		if err != c.err || e.Reopens != c.reopens {
			b.Fatalf("%s: %+v, %v", c.name, e, err)
		}
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.ActiveEpisode("bench-a", c.fingerprint); err != c.err {
					b.Fatal(err)
				}
			}
		})
	}
}
