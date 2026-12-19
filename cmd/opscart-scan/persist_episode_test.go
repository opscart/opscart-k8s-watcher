package main

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// opscart-scan writes incidents but no scan snapshot, so an incident it
// detects first has no retention watermark of its own. Its episode is
// verifiable only when the same cluster key already holds an older snapshot,
// for example from the dashboard sharing the database.
func TestPersistFindingsEpisodeWatermark(t *testing.T) {
	issue := models.EmergencyIssue{Severity: "high", Resource: "pod", Namespace: "shop",
		Name: "checkout-7d9f8b6c5d-x2k4q", Reason: "ProbeFailure"}
	fingerprint := store.WorkloadFingerprintForPod("shop", issue.Name, store.IssueProbeFailure)
	for _, prior := range []bool{false, true} {
		db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "scan.db"))
		if err != nil {
			t.Fatal(err)
		}
		if prior {
			if err := db.WriteSnapshot("cluster-a", "dashboard", store.SnapshotData{ScannedAt: time.Now().Add(-time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		persistFindings(db, "cluster-a", "scan-1", []models.EmergencyIssue{issue}, nil)
		e, err := db.ActiveEpisode("cluster-a", fingerprint)
		switch {
		case prior && (err != nil || e.Reopens != 0):
			t.Errorf("with a prior snapshot: %+v, %v", e, err)
		case !prior && !errors.Is(err, store.ErrEpisodeUnverified):
			t.Errorf("without a snapshot: %+v, %v", e, err)
		}
		db.Close()
	}
}
