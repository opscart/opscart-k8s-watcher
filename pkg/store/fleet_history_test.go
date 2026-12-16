package store

import (
	"path/filepath"
	"testing"
	"time"
)

func TestFleetHistoryBuckets(t *testing.T) {
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().Truncate(time.Second)
	for _, p := range []struct {
		cluster, id string
		age         time.Duration
		n           int
	}{{"a", "1", 25 * time.Hour, 9}, {"a", "2", 20 * time.Minute, 2}, {"a", "3", 10 * time.Minute, 5}, {"b", "4", 2 * time.Hour, 8}, {"a", "5", 24 * time.Hour, 0}} {
		if err := s.WriteSnapshot(p.cluster, p.id, SnapshotData{ScannedAt: now.Add(-p.age), CriticalCount: p.n}); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.FleetHistory("a", now)
	if err != nil || h[0] == nil || *h[0] != 0 || h[23] == nil || *h[23] != 5 {
		t.Fatalf("unexpected history %v, %v", h, err)
	}
	for _, v := range h[1:23] {
		if v != nil {
			t.Fatal("missing hour reported as observed")
		}
	}
}
