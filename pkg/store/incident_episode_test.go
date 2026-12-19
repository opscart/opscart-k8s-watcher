package store

import (
	"errors"
	"testing"
	"time"
)

// Episode fixtures drive the real writer (UpsertIncidents, ResolveMissing,
// PruneOlderThan) and move stored times only, never identity, so no test
// sleeps. Every value is synthetic.

const epCluster = "cluster-a"

func episodeIncident() IncidentData {
	return workloadIncident("shop", "checkout-7d9f8b6c5d-x2k4q", IssueProbeFailure, "high", 0)
}

// detectEpisode records a scan snapshot and then the incidents, in the order
// the dashboard's writer uses.
func detectEpisode(t *testing.T, s *SQLiteStore, cluster string, incidents ...IncidentData) {
	t.Helper()
	if err := s.WriteSnapshot(cluster, "scan-detect", SnapshotData{ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	upsert(t, s, cluster, incidents...)
}

// shiftCluster moves every stored time of cluster back by age, as if all of
// its history had happened age earlier.
func shiftCluster(t *testing.T, s *SQLiteStore, cluster string, age time.Duration) {
	t.Helper()
	d := int64(age.Seconds())
	for _, u := range []struct {
		query string
		args  []any
	}{
		{`UPDATE incidents SET first_seen = first_seen - ?, last_seen = last_seen - ?,
			absent_since = absent_since - ? WHERE cluster = ?`, []any{d, d, d, cluster}},
		{`UPDATE incident_events SET occurred_at = occurred_at - ?
			WHERE incident_id IN (SELECT id FROM incidents WHERE cluster = ?)`, []any{d, cluster}},
		{`UPDATE cluster_snapshots SET scanned_at = scanned_at - ? WHERE cluster = ?`, []any{d, cluster}},
	} {
		if _, err := s.db.Exec(u.query, u.args...); err != nil {
			t.Fatalf("shift cluster: %v", err)
		}
	}
}

// resolveEpisode resolves every active incident of cluster through both
// ResolveMissing steps.
func resolveEpisode(t *testing.T, s *SQLiteStore, cluster string) {
	t.Helper()
	if err := s.UpsertIncidents(cluster, "scan-miss", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveMissing(cluster, "scan-miss"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE incidents SET absent_since = absent_since - ? WHERE cluster = ?`,
		int64(resolveAfter.Seconds()), cluster); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ResolveMissing(cluster, "scan-miss"); err != nil || n == 0 {
		t.Fatalf("ResolveMissing resolved %d, err %v", n, err)
	}
}

// reopenEpisode produces one genuine reopen: the resolution lies outside the
// flap-absorption window when the incident reappears.
func reopenEpisode(t *testing.T, s *SQLiteStore, cluster string, inc IncidentData) {
	t.Helper()
	shiftCluster(t, s, cluster, 2*time.Hour)
	resolveEpisode(t, s, cluster)
	if _, err := s.db.Exec(`UPDATE incident_events SET occurred_at = occurred_at - ?
		WHERE event_type = 'RESOLVED' AND incident_id IN (SELECT id FROM incidents WHERE cluster = ?)`,
		int64((flapAbsorptionWindow + time.Minute).Seconds()), cluster); err != nil {
		t.Fatal(err)
	}
	upsert(t, s, cluster, inc)
}

func mustEpisode(t *testing.T, s *SQLiteStore, cluster, fingerprint string) IncidentEpisode {
	t.Helper()
	e, err := s.ActiveEpisode(cluster, fingerprint)
	if err != nil {
		t.Fatalf("ActiveEpisode(%q): %v", cluster, err)
	}
	return e
}

func wantEpisodeErr(t *testing.T, s *SQLiteStore, cluster, fingerprint string, want error) {
	t.Helper()
	e, err := s.ActiveEpisode(cluster, fingerprint)
	if !errors.Is(err, want) {
		t.Fatalf("ActiveEpisode(%q, %q) = %+v, %v; want %v", cluster, fingerprint, e, err, want)
	}
	if e != (IncidentEpisode{}) {
		t.Fatalf("rejected lookup returned episode %+v", e)
	}
}

func TestActiveEpisodeZeroReopens(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	e := mustEpisode(t, s, epCluster, inc.Fingerprint)
	rec, err := s.GetIncidentHistory(epCluster, inc.Fingerprint)
	if err != nil || rec == nil {
		t.Fatalf("GetIncidentHistory: %+v, %v", rec, err)
	}
	if !e.FirstSeen.Equal(rec.FirstSeen) || e.Reopens != 0 {
		t.Fatalf("episode %+v, want first seen %v and no reopens", e, rec.FirstSeen)
	}
}

// The episode counts genuine reopens exactly as the registry does, and keeps
// the record's first detection.
func TestActiveEpisodeGenuineReopens(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	first := mustEpisode(t, s, epCluster, inc.Fingerprint)
	reopenEpisode(t, s, epCluster, inc)
	reopenEpisode(t, s, epCluster, inc)
	e := mustEpisode(t, s, epCluster, inc.Fingerprint)
	if e.Reopens != 2 || !e.FirstSeen.Equal(first.FirstSeen.Add(-4*time.Hour)) {
		t.Fatalf("episode %+v after two reopens, first %+v", e, first)
	}
	items, _, err := s.QueryRegistryIncidents(allOf(epCluster))
	if err != nil || len(items) != 1 || items[0].ReopenCount != e.Reopens || !items[0].FirstSeen.Equal(e.FirstSeen) {
		t.Fatalf("registry %+v, %v; episode %+v", items, err, e)
	}
}

func TestActiveEpisodeAbsorbedFlapKeepsEpisode(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	reopenEpisode(t, s, epCluster, inc)
	before := mustEpisode(t, s, epCluster, inc.Fingerprint)
	shiftCluster(t, s, epCluster, time.Hour)
	resolveEpisode(t, s, epCluster)
	upsert(t, s, epCluster, inc) // within the flap-absorption window
	after := mustEpisode(t, s, epCluster, inc.Fingerprint)
	if after.Reopens != before.Reopens || !after.FirstSeen.Equal(before.FirstSeen.Add(-time.Hour)) {
		t.Fatalf("absorbed flap changed the episode: before %+v, after %+v", before, after)
	}
}

func TestActiveEpisodeRejectsResolvedAndUnknown(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	wantEpisodeErr(t, s, epCluster, "shop/Workload/other/probe_failure", ErrNoActiveEpisode)
	wantEpisodeErr(t, s, epCluster, "shop/Workload/checkout/crash_loop", ErrNoActiveEpisode)
	resolveEpisode(t, s, epCluster)
	wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrNoActiveEpisode)
}

func TestActiveEpisodeRejectsInvalidFingerprint(t *testing.T) {
	s := openTestStore(t)
	detectEpisode(t, s, epCluster, episodeIncident())
	for _, fp := range []string{"", "probe_failure", "shop/checkout/probe_failure",
		"shop//checkout/probe_failure", "shop/Workload/checkout/", "/Workload/checkout/probe_failure"} {
		wantEpisodeErr(t, s, epCluster, fp, ErrEpisodeUnverified)
	}
}

func TestActiveEpisodeReportsDatabaseErrors(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	s.Close()
	e, err := s.ActiveEpisode(epCluster, inc.Fingerprint)
	if err == nil || e != (IncidentEpisode{}) {
		t.Fatalf("closed database returned %+v, %v", e, err)
	}
	var none *SQLiteStore
	if _, err := none.ActiveEpisode(epCluster, inc.Fingerprint); err == nil {
		t.Fatal("nil store returned no error")
	}
}

// Metadata the writer could never have produced leaves the episode
// unverifiable rather than guessed.
func TestActiveEpisodeRejectsInconsistentHistory(t *testing.T) {
	cases := map[string]string{
		"zero first seen":            `UPDATE incidents SET first_seen = 0`,
		"last seen before first":     `UPDATE incidents SET last_seen = first_seen - 1`,
		"detected after first seen":  `UPDATE incident_events SET occurred_at = occurred_at + 1 WHERE event_type = 'DETECTED'`,
		"detected missing (legacy)":  `DELETE FROM incident_events WHERE event_type = 'DETECTED'`,
		"event before first seen":    `UPDATE incident_events SET occurred_at = (SELECT first_seen - 1 FROM incidents) WHERE event_type = 'REOPENED'`,
		"second detection":           `INSERT INTO incident_events (incident_id, scan_id, occurred_at, event_type) SELECT id, 'x', last_seen, 'DETECTED' FROM incidents`,
		"reopen without resolution":  `INSERT INTO incident_events (incident_id, scan_id, occurred_at, event_type) SELECT id, 'x', last_seen, 'REOPENED' FROM incidents`,
		"resolution without reopen":  `INSERT INTO incident_events (incident_id, scan_id, occurred_at, event_type) SELECT id, 'x', last_seen, 'RESOLVED' FROM incidents`,
		"journal predates snapshots": `UPDATE cluster_snapshots SET scanned_at = scanned_at + 7200 + 60`,
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTestStore(t)
			inc := episodeIncident()
			detectEpisode(t, s, epCluster, inc)
			reopenEpisode(t, s, epCluster, inc)
			mustEpisode(t, s, epCluster, inc.Fingerprint)
			if _, err := s.db.Exec(q); err != nil {
				t.Fatal(err)
			}
			wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
		})
	}
}

// insertLegacyEpisode stores a record the way an older writer did, under a
// legacy issue-type spelling, with its detection event.
func insertLegacyEpisode(t *testing.T, s *SQLiteStore, fingerprint, status string, firstSeen time.Time) {
	t.Helper()
	inc := episodeIncident()
	inc.Fingerprint, inc.IssueType = fingerprint, "ProbeFailure"
	id := insertRawIncident(t, s, epCluster, inc, status, firstSeen, firstSeen.Add(time.Minute))
	insertRawEvent(t, s, id, "DETECTED", "Detected", 0, firstSeen)
	if status == "resolved" {
		insertRawEvent(t, s, id, "RESOLVED", "Resolved", 0, firstSeen.Add(time.Minute))
	}
}

func TestActiveEpisodeLegacyFingerprintAlias(t *testing.T) {
	s := openTestStore(t)
	first := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := s.WriteSnapshot(epCluster, "scan-old", SnapshotData{ScannedAt: first}); err != nil {
		t.Fatal(err)
	}
	legacy := "shop/Workload/checkout/ProbeFailure"
	insertLegacyEpisode(t, s, legacy, "active", first)
	for _, fp := range []string{episodeIncident().Fingerprint, legacy} {
		if e := mustEpisode(t, s, epCluster, fp); !e.FirstSeen.Equal(first) || e.Reopens != 0 {
			t.Fatalf("lookup %q: %+v", fp, e)
		}
	}
	// The writer keeps updating the legacy record, so the episode holds.
	upsert(t, s, epCluster, episodeIncident())
	if e := mustEpisode(t, s, epCluster, episodeIncident().Fingerprint); !e.FirstSeen.Equal(first) {
		t.Fatalf("after canonical write: %+v", e)
	}
}

func TestActiveEpisodeConflictingAliases(t *testing.T) {
	first := time.Now().Add(-time.Hour).Truncate(time.Second)
	setup := func(t *testing.T) *SQLiteStore {
		s := openTestStore(t)
		if err := s.WriteSnapshot(epCluster, "scan-old", SnapshotData{ScannedAt: first.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		insertLegacyEpisode(t, s, episodeIncident().Fingerprint, "active", first)
		return s
	}
	t.Run("two active records", func(t *testing.T) {
		s := setup(t)
		insertLegacyEpisode(t, s, "shop/Workload/checkout/ProbeFailure", "active", first.Add(-time.Minute))
		wantEpisodeErr(t, s, epCluster, episodeIncident().Fingerprint, ErrEpisodeAmbiguous)
		wantEpisodeErr(t, s, epCluster, "shop/Workload/checkout/ProbeFailure", ErrEpisodeAmbiguous)
	})
	t.Run("resolved alias with the same first detection", func(t *testing.T) {
		s := setup(t)
		insertLegacyEpisode(t, s, "shop/Workload/checkout/ProbeFailure", "resolved", first)
		wantEpisodeErr(t, s, epCluster, episodeIncident().Fingerprint, ErrEpisodeAmbiguous)
	})
	t.Run("resolved alias with another first detection", func(t *testing.T) {
		s := setup(t)
		insertLegacyEpisode(t, s, "shop/Workload/checkout/ProbeFailure", "resolved", first.Add(-30*time.Minute))
		if e := mustEpisode(t, s, epCluster, episodeIncident().Fingerprint); !e.FirstSeen.Equal(first) {
			t.Fatalf("episode %+v, want the active record", e)
		}
	})
}

func TestActiveEpisodeIsolatesClusters(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, "cluster-a", inc)
	detectEpisode(t, s, "cluster-b", inc)
	reopenEpisode(t, s, "cluster-b", inc)
	a := mustEpisode(t, s, "cluster-a", inc.Fingerprint)
	b := mustEpisode(t, s, "cluster-b", inc.Fingerprint)
	if a.Reopens != 0 || b.Reopens != 1 || a.FirstSeen.Equal(b.FirstSeen) {
		t.Fatalf("cluster episodes not isolated: a %+v, b %+v", a, b)
	}
	resolveEpisode(t, s, "cluster-a")
	wantEpisodeErr(t, s, "cluster-a", inc.Fingerprint, ErrNoActiveEpisode)
	wantEpisodeErr(t, s, "", inc.Fingerprint, ErrNoActiveEpisode)
	if got := mustEpisode(t, s, "cluster-b", inc.Fingerprint); got != b {
		t.Fatalf("cluster-b episode changed with cluster-a: %+v -> %+v", b, got)
	}
}
