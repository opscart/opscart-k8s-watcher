package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// While acquisition is not trustworthy the cluster's evidence is incomplete,
// so a missing finding proves nothing. An analysis pass over such a snapshot
// must publish nothing and write nothing — in particular it must not reach
// ResolveMissing, which would close every incident that "disappeared" only
// because the API could not be read.
func TestDegradedAcquisitionNeverResolvesIncidents(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "incidents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	incident := store.IncidentData{Fingerprint: "apps/Deployment/web/crashloop", Namespace: "apps", Resource: "web", IssueType: "crashloop", Severity: "critical"}
	if _, err := persistCompleteIncidentBatch(db, "a", "scan-1", []store.IncidentData{incident}, alwaysTrusted); err != nil {
		t.Fatal(err)
	}
	active := func() int {
		items, _, err := db.QueryIncidents(store.IncidentFilter{Cluster: "a", Status: "active"})
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}
	if active() != 1 {
		t.Fatal("setup: incident not active")
	}

	state := &dashboardState{ctx: "a", db: db, lastPersistedAt: time.Time{}}
	for _, acquisitionState := range []clusterstate.AcquisitionState{
		clusterstate.AcquisitionDegraded, clusterstate.AcquisitionResyncing, clusterstate.AcquisitionStale,
	} {
		cs := clusterstate.NewClusterState("a")
		cs.SetAcquisitionState(acquisitionState)
		snapshot := cs.Publish() // empty resources: the incident's pod "vanished"

		runAnalysisPass(state, snapshot, nil)

		if state.scan != nil {
			t.Fatalf("%s: an untrustworthy snapshot produced a published scan", acquisitionState)
		}
		if got := active(); got != 1 {
			t.Fatalf("%s: %d active incidents after the pass, want 1 (no false resolution)", acquisitionState, got)
		}
		if snap, err := db.GetLatestSnapshot("a"); err != nil || snap != nil {
			t.Fatalf("%s: a history snapshot was written for untrustworthy evidence: %v %v", acquisitionState, snap, err)
		}
	}
}
