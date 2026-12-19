package main

import (
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes/fake"
)

// trustCycle returns a runtime whose acquisition went HEALTHY, then
// DEGRADED, then HEALTHY again, and the snapshot published before the
// outage. Its state is driven directly, without informers.
func trustCycle(t *testing.T) (*acquisition.Runtime, *clusterstate.ClusterSnapshot) {
	t.Helper()
	rt := acquisition.NewRuntime("a", fake.NewSimpleClientset())
	cs := rt.ClusterState()
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	before := cs.Publish()
	for _, s := range []clusterstate.AcquisitionState{clusterstate.AcquisitionDegraded, clusterstate.AcquisitionHealthy} {
		time.Sleep(time.Millisecond) // distinct transition times
		cs.SetAcquisitionState(s)
		cs.Publish()
	}
	return rt, before
}

func alwaysTrusted() bool { return true }

func openStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "analysis.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// A pass that read its snapshot before an outage must not publish once the
// cluster has gone through a full outage and recovery: the recovered state
// is trustworthy again, but that pass's evidence predates the outage.
func TestAnalysisFromBeforeOutageAndRecoveryNeverPublishes(t *testing.T) {
	rt, before := trustCycle(t)
	db := openStore(t)
	state := &dashboardState{ctx: "a", db: db, acquisition: rt, costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}

	runAnalysisPass(state, before, nil)

	if state.scan != nil {
		t.Fatal("a pre-outage pass published after recovery")
	}
	if !state.observation.CompletedAt.IsZero() {
		t.Fatal("a pre-outage pass advanced the last successful scan time")
	}
	if snap, err := db.GetLatestSnapshot("a"); err != nil || snap != nil {
		t.Fatalf("a pre-outage pass wrote history: %v %v", snap, err)
	}

	runAnalysisPass(state, rt.ClusterState().Latest(), nil)
	if state.scan == nil || state.observation.CompletedAt.IsZero() {
		t.Fatal("a pass over the recovered state must publish")
	}
}

// invalidatingStore turns acquisition untrustworthy in the middle of
// persistence, right as one chosen write happens, and counts the writes
// that follow.
type invalidatingStore struct {
	store.Store
	rt                      *acquisition.Runtime
	at                      string // "snapshot", "incidents" or "prune"
	resolves, scanHistories atomic.Int64
}

func (s *invalidatingStore) invalidate(step string) {
	if step == s.at {
		s.rt.ClusterState().SetAcquisitionState(clusterstate.AcquisitionDegraded)
		s.rt.ClusterState().Publish()
	}
}

func (s *invalidatingStore) WriteSnapshot(cluster, scanID string, d store.SnapshotData) error {
	s.invalidate("snapshot")
	return s.Store.WriteSnapshot(cluster, scanID, d)
}

func (s *invalidatingStore) UpsertIncidents(cluster, scanID string, incidents []store.IncidentData) error {
	s.invalidate("incidents")
	return s.Store.UpsertIncidents(cluster, scanID, incidents)
}

func (s *invalidatingStore) PruneOlderThan(cluster string, cutoff time.Time) (int, error) {
	s.invalidate("prune")
	return s.Store.PruneOlderThan(cluster, cutoff)
}

func (s *invalidatingStore) ResolveMissing(cluster, scanID string) (int, error) {
	s.resolves.Add(1)
	return s.Store.ResolveMissing(cluster, scanID)
}

func (s *invalidatingStore) WriteScanHistory(cluster, scanID string, meta store.ScanMeta) error {
	s.scanHistories.Add(1)
	return s.Store.WriteScanHistory(cluster, scanID, meta)
}

// Acquisition that fails while a pass is persisting stops the pass at its
// next write: no incident is resolved from the invalidated evidence, no
// successful scan is recorded, and the last successful scan time stays put.
// Retention pruning is the last write before the successful history row, so
// a failure there tests the final commit point. Resolution ran before that
// failure, from evidence that was still trustworthy, and is kept.
func TestAcquisitionFailureDuringPersistenceStopsThePass(t *testing.T) {
	for _, tt := range []struct {
		at       string
		resolved bool // resolution ran before the failure
	}{{"snapshot", false}, {"incidents", false}, {"prune", true}} {
		at := tt.at
		t.Run("during "+at+" write", func(t *testing.T) {
			db := openStore(t)
			open := store.IncidentData{Fingerprint: "apps/Deployment/web/crashloop", Namespace: "apps",
				Resource: "web", IssueType: "crashloop", Severity: "critical"}
			if err := db.UpsertIncidents("a", "seed", []store.IncidentData{open}); err != nil {
				t.Fatal(err)
			}
			rt := acquisition.NewRuntime("a", fake.NewSimpleClientset())
			rt.ClusterState().SetAcquisitionState(clusterstate.AcquisitionHealthy)
			snapshot := rt.ClusterState().Publish() // empty: the incident's pod is absent
			spy := &invalidatingStore{Store: db, rt: rt, at: at}
			state := &dashboardState{ctx: "a", db: spy, acquisition: rt, retentionDays: 30,
				costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}

			runAnalysisPass(state, snapshot, nil)

			if !tt.resolved {
				if got := spy.resolves.Load(); got != 0 {
					t.Fatalf("ResolveMissing called %d times after acquisition failed", got)
				}
				if got := activeIncidents(t, db, "a"); got != 1 {
					t.Fatalf("%d active incidents, want the open one kept", got)
				}
			}
			if got := spy.scanHistories.Load(); got != 0 {
				t.Fatalf("a successful scan was recorded %d times from invalidated evidence", got)
			}
			if !state.observation.CompletedAt.IsZero() {
				t.Fatal("the last successful scan time advanced")
			}
			if !state.lastPersistedAt.IsZero() {
				t.Fatal("an aborted write must not delay the next trustworthy persistence")
			}
		})
	}
}
