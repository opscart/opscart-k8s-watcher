package main

import (
	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes/fake"
	"testing"
	"time"
)

func TestIndependentOldSnapshotAfterRecovery(t *testing.T) {
	rt := acquisition.NewRuntime("local", fake.NewSimpleClientset())
	state := newServer([]string{"local"}, store.NullStore{}, 0, false).getState("local")
	state.acquisition = rt
	cs := rt.ClusterState()
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	old := cs.Publish()
	runAnalysisPass(state, old, []string{"local"})
	before := state.observation.CompletedAt
	cs.SetAcquisitionState(clusterstate.AcquisitionDegraded)
	cs.Publish()
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	now := cs.Publish()
	runAnalysisPass(state, old, []string{"local"})
	t.Logf("input generation %d latest %d availability %s", old.Generation(), now.Generation(), state.availability(time.Now()).State)
	if state.observation.CompletedAt.After(before) {
		t.Error("pre-outage snapshot accepted after recovery")
	}
}

type dropDB struct {
	store.NullStore
	drop              func()
	history, resolved bool
}

func (d *dropDB) WriteSnapshot(a, b string, s store.SnapshotData) error { d.drop(); return nil }
func (d *dropDB) WriteScanHistory(a, b string, s store.ScanMeta) error  { d.history = true; return nil }
func TestIndependentDropDuringPersistence(t *testing.T) {
	rt := acquisition.NewRuntime("local", fake.NewSimpleClientset())
	cs := rt.ClusterState()
	db := &dropDB{drop: func() { cs.SetAcquisitionState(clusterstate.AcquisitionDegraded); cs.Publish() }}
	state := newServer([]string{"local"}, db, 0, false).getState("local")
	state.acquisition = rt
	cs.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	runAnalysisPass(state, cs.Publish(), []string{"local"})
	if db.resolved || db.history || !state.observation.CompletedAt.IsZero() {
		t.Errorf("after degradation ResolveMissing called=%v history=%v completed=%v", db.resolved, db.history, state.observation.CompletedAt)
	}
}
func (d *dropDB) ResolveMissing(cluster, scanID string) (int, error) {
	d.resolved = true
	return 0, nil
}
