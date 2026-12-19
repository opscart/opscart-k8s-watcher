package store

import (
	"testing"
	"time"
)

// History completeness: the evidence that a record's journal still holds
// every genuine reopen, under every writer, the prune implementation and
// clock-ordered event sequences.

// Retention trims old events of active incidents, REOPENED included, so a
// pruned reopen count could equal an earlier episode's. A retained snapshot
// at or before the first detection proves no prune reached this journal;
// without one the episode is unverifiable.
func TestActiveEpisodeRetention(t *testing.T) {
	t.Run("prune before first detection keeps the episode", func(t *testing.T) {
		s := openTestStore(t)
		inc := episodeIncident()
		detectEpisode(t, s, epCluster, inc)
		reopenEpisode(t, s, epCluster, inc)
		before := mustEpisode(t, s, epCluster, inc.Fingerprint)
		if _, err := s.PruneOlderThan(epCluster, before.FirstSeen.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		if after := mustEpisode(t, s, epCluster, inc.Fingerprint); after != before {
			t.Fatalf("prune changed the episode: %+v -> %+v", before, after)
		}
	})
	t.Run("prune inside the journal is unverifiable", func(t *testing.T) {
		s := openTestStore(t)
		inc := episodeIncident()
		detectEpisode(t, s, epCluster, inc)
		reopenEpisode(t, s, epCluster, inc) // reopen 1
		reopenEpisode(t, s, epCluster, inc) // reopen 2
		e := mustEpisode(t, s, epCluster, inc.Fingerprint)
		// Cut between the two reopens: the first REOPENED goes, the DETECTED
		// event stays, and the registry's count falls to an earlier episode's.
		cutoff := e.FirstSeen.Add(3 * time.Hour)
		if _, err := s.PruneOlderThan(epCluster, cutoff); err != nil {
			t.Fatal(err)
		}
		items, _, err := s.QueryRegistryIncidents(allOf(epCluster))
		if err != nil || len(items) != 1 || items[0].ReopenCount != 1 || !items[0].FirstSeen.Equal(e.FirstSeen) {
			t.Fatalf("expected the pruned registry count to collide with episode 1: %+v, %v", items, err)
		}
		wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
	})
	t.Run("no snapshot at or before first detection", func(t *testing.T) {
		s := openTestStore(t)
		inc := episodeIncident()
		upsert(t, s, epCluster, inc) // e.g. written by a tool that records no snapshot
		wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
		if err := s.WriteSnapshot(epCluster, "later", SnapshotData{ScannedAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
	})
	t.Run("long-lived incident without pruning", func(t *testing.T) {
		s := openTestStore(t)
		inc := episodeIncident()
		detectEpisode(t, s, epCluster, inc)
		shiftCluster(t, s, epCluster, 400*24*time.Hour)
		upsert(t, s, epCluster, inc)
		if e := mustEpisode(t, s, epCluster, inc.Fingerprint); e.Reopens != 0 {
			t.Fatalf("episode %+v", e)
		}
	})
}

// The retained DETECTED event is not evidence that the journal is complete:
// pruning keeps it at any age, and a cutoff that removes a whole
// RESOLVED/REOPENED pair leaves counts balanced and the sequence alternating.
// Only the snapshot watermark detects the lowered count.
func TestActiveEpisodeRetainedDetectionIsInsufficient(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	reopenEpisode(t, s, epCluster, inc)
	reopenEpisode(t, s, epCluster, inc)
	e := mustEpisode(t, s, epCluster, inc.Fingerprint)
	if _, err := s.PruneOlderThan(epCluster, e.FirstSeen.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var detectedAt, reopens, resolves int64
	if err := s.db.QueryRow(`SELECT
		(SELECT occurred_at FROM incident_events WHERE event_type = 'DETECTED'),
		(SELECT COUNT(*) FROM incident_events WHERE event_type = 'REOPENED'),
		(SELECT COUNT(*) FROM incident_events WHERE event_type = 'RESOLVED')`).Scan(&detectedAt, &reopens, &resolves); err != nil {
		t.Fatal(err)
	}
	if detectedAt != e.FirstSeen.Unix() || reopens != 1 || resolves != 1 {
		t.Fatalf("detected %d (first %d), reopens %d, resolves %d", detectedAt, e.FirstSeen.Unix(), reopens, resolves)
	}
	wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
}

// An active incident older than the cutoff fails closed after a prune even
// when none of its own events were removed: the store cannot tell.
func TestActiveEpisodeOldIncidentAfterPrune(t *testing.T) {
	s := openTestStore(t)
	inc := episodeIncident()
	detectEpisode(t, s, epCluster, inc)
	shiftCluster(t, s, epCluster, 100*24*time.Hour)
	upsert(t, s, epCluster, inc)
	mustEpisode(t, s, epCluster, inc.Fingerprint)
	if _, err := s.PruneOlderThan(epCluster, time.Now().AddDate(0, 0, -90)); err != nil {
		t.Fatal(err)
	}
	wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
}

// The watermark is any snapshot of the same cluster key, whichever scan or
// writer stored it, because a prune deletes all of the key's snapshots older
// than its cutoff together with the events. Another key's snapshot proves
// nothing.
func TestActiveEpisodeWatermarkSources(t *testing.T) {
	t.Run("earlier scan without this incident", func(t *testing.T) {
		s := openTestStore(t)
		if err := s.WriteSnapshot(epCluster, "earlier", SnapshotData{ScannedAt: time.Now().Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		upsert(t, s, epCluster, workloadIncident("shop", "other-0", IssueCrashLoop, "high", 0))
		upsert(t, s, epCluster, episodeIncident()) // later scan; its own snapshot failed
		mustEpisode(t, s, epCluster, episodeIncident().Fingerprint)
	})
	t.Run("snapshot of another cluster key", func(t *testing.T) {
		s := openTestStore(t)
		if err := s.WriteSnapshot("cluster-b", "other", SnapshotData{ScannedAt: time.Now().Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
		upsert(t, s, epCluster, episodeIncident())
		wantEpisodeErr(t, s, epCluster, episodeIncident().Fingerprint, ErrEpisodeUnverified)
	})
	t.Run("failed snapshot on the first scan", func(t *testing.T) {
		s := openTestStore(t)
		upsert(t, s, epCluster, episodeIncident()) // snapshot write failed, incidents written
		if err := s.WriteSnapshot(epCluster, "next", SnapshotData{ScannedAt: time.Now().Add(time.Second)}); err != nil {
			t.Fatal(err)
		}
		wantEpisodeErr(t, s, epCluster, episodeIncident().Fingerprint, ErrEpisodeUnverified)
	})
}

// Snapshot and first detection share second precision: a snapshot in the
// same second proves the journal, one second later does not. Distinct
// incidents sharing a first detection are independent; equal first
// detections in two clusters stay isolated.
func TestActiveEpisodeIdenticalFirstSeen(t *testing.T) {
	first := time.Now().Add(-time.Hour).Truncate(time.Second)
	s := openTestStore(t)
	for _, c := range []string{epCluster, "cluster-b"} {
		if err := s.WriteSnapshot(c, "boundary", SnapshotData{ScannedAt: first}); err != nil {
			t.Fatal(err)
		}
		for _, pod := range []string{"checkout-7d9f8b6c5d-x2k4q", "billing-0"} {
			inc := workloadIncident("shop", pod, IssueProbeFailure, "high", 0)
			id := insertRawIncident(t, s, c, inc, "active", first, first.Add(time.Minute))
			insertRawEvent(t, s, id, "DETECTED", "Detected", 0, first)
		}
	}
	for _, c := range []string{epCluster, "cluster-b"} {
		for _, pod := range []string{"checkout-7d9f8b6c5d-x2k4q", "billing-0"} {
			if e := mustEpisode(t, s, c, WorkloadFingerprintForPod("shop", pod, IssueProbeFailure)); !e.FirstSeen.Equal(first) {
				t.Fatalf("%s/%s: %+v", c, pod, e)
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE cluster_snapshots SET scanned_at = scanned_at + 1 WHERE cluster = ?`, epCluster); err != nil {
		t.Fatal(err)
	}
	wantEpisodeErr(t, s, epCluster, episodeIncident().Fingerprint, ErrEpisodeUnverified)
	mustEpisode(t, s, "cluster-b", episodeIncident().Fingerprint)
}

// The writer alternates RESOLVED and REOPENED in time, starting with a
// resolution, and an active record ends on a reopen. A journal whose counts
// balance but whose order the writer could not have produced (a clock that
// moved backwards, or altered rows) is unverifiable, since the watermark
// proof itself assumes time moves forward.
func TestActiveEpisodeRejectsMisorderedLifecycle(t *testing.T) {
	cases := map[string]string{
		"reopen before its resolution": `UPDATE incident_events SET occurred_at = occurred_at - 3600 WHERE event_type = 'REOPENED'`,
		"two resolutions then two reopens": `UPDATE incident_events SET occurred_at = (SELECT first_seen + 60 FROM incidents)
			WHERE event_type = 'RESOLVED'`,
	}
	for name, q := range cases {
		t.Run(name, func(t *testing.T) {
			s := openTestStore(t)
			inc := episodeIncident()
			detectEpisode(t, s, epCluster, inc)
			reopenEpisode(t, s, epCluster, inc)
			reopenEpisode(t, s, epCluster, inc)
			mustEpisode(t, s, epCluster, inc.Fingerprint)
			if _, err := s.db.Exec(q); err != nil {
				t.Fatal(err)
			}
			wantEpisodeErr(t, s, epCluster, inc.Fingerprint, ErrEpisodeUnverified)
		})
	}
}
