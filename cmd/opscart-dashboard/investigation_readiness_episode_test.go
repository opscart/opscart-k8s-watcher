package main

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// episodeDB is a temporary incident store driven through the real writer.
// raw is a second handle that only moves stored times, never identity, so
// the lifecycle can be compressed without sleeping.
type episodeDB struct {
	t   *testing.T
	db  *store.SQLiteStore
	raw *sql.DB
}

func openEpisodeDB(t *testing.T) *episodeDB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "episodes.db")
	db, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close(); db.Close() })
	return &episodeDB{t: t, db: db, raw: raw}
}

func probeIncident() store.IncidentData {
	return store.IncidentData{Fingerprint: rFingerprint, Namespace: rNamespace, Resource: rPod,
		IssueType: store.IssueProbeFailure, Severity: "high", DetailsJSON: "{}"}
}

func (d *episodeDB) exec(query string, args ...any) {
	d.t.Helper()
	if _, err := d.raw.Exec(query, args...); err != nil {
		d.t.Fatal(err)
	}
}

// detect records a snapshot and then the incident, as persistAnalysis does,
// and moves that history two hours back so later events follow it.
func (d *episodeDB) detect(cluster string) {
	d.t.Helper()
	if err := d.db.WriteSnapshot(cluster, "scan-detect", store.SnapshotData{ScannedAt: time.Now()}); err != nil {
		d.t.Fatal(err)
	}
	d.write(cluster)
	const age = int64(2 * time.Hour / time.Second)
	d.exec(`UPDATE incidents SET first_seen = first_seen - ?, last_seen = last_seen - ? WHERE cluster = ?`, age, age, cluster)
	d.exec(`UPDATE incident_events SET occurred_at = occurred_at - ?
		WHERE incident_id IN (SELECT id FROM incidents WHERE cluster = ?)`, age, cluster)
	d.exec(`UPDATE cluster_snapshots SET scanned_at = scanned_at - ? WHERE cluster = ?`, age, cluster)
}

// write is one scan that still observes the incident.
func (d *episodeDB) write(cluster string) {
	d.t.Helper()
	if err := d.db.UpsertIncidents(cluster, "scan-write", []store.IncidentData{probeIncident()}); err != nil {
		d.t.Fatal(err)
	}
}

// resolve is two scans without the incident, its absence aged past the
// store's resolution delay in between.
func (d *episodeDB) resolve(cluster string) {
	d.t.Helper()
	if err := d.db.UpsertIncidents(cluster, "scan-miss", nil); err != nil {
		d.t.Fatal(err)
	}
	if _, err := d.db.ResolveMissing(cluster, "scan-miss"); err != nil {
		d.t.Fatal(err)
	}
	d.exec(`UPDATE incidents SET absent_since = absent_since - 600 WHERE cluster = ?`, cluster)
	if n, err := d.db.ResolveMissing(cluster, "scan-miss"); err != nil || n != 1 {
		d.t.Fatalf("resolved %d, %v", n, err)
	}
}

// reopen is a genuine recurrence: the incident reappears after the
// flap-absorption window. Earlier lifecycle events move 30 minutes back
// first so the journal keeps the writer's order; first_seen is untouched.
func (d *episodeDB) reopen(cluster string) {
	d.t.Helper()
	d.exec(`UPDATE incident_events SET occurred_at = occurred_at - 1800
		WHERE event_type IN ('RESOLVED', 'REOPENED')
		AND incident_id IN (SELECT id FROM incidents WHERE cluster = ?)`, cluster)
	d.resolve(cluster)
	d.exec(`UPDATE incident_events SET occurred_at = occurred_at - 1200
		WHERE id = (SELECT MAX(e.id) FROM incident_events e JOIN incidents i ON i.id = e.incident_id
			WHERE i.cluster = ? AND e.event_type = 'RESOLVED')`, cluster)
	d.write(cluster)
}

// unsupportedStore persists nothing and cannot verify an episode.
type unsupportedStore struct{ store.NullStore }

// fakeEpisodes answers every lookup with a fixed result.
type fakeEpisodes struct {
	store.NullStore
	episode store.IncidentEpisode
	err     error
	asked   []string
}

func (f *fakeEpisodes) ActiveEpisode(cluster, _ string) (store.IncidentEpisode, error) {
	f.asked = append(f.asked, cluster)
	return f.episode, f.err
}

func configured(contexts ...string) func(string) bool {
	return (&server{clusterList: contexts}).configuredCluster
}

func TestReadinessEpisodeSourceUnavailable(t *testing.T) {
	e := openEpisodeDB(t)
	clock := func() time.Time { return time.Now() }
	cases := map[string]struct {
		db         store.Store
		persistent bool
	}{
		"missing store":       {nil, true},
		"null store":          {&store.NullStore{}, true},
		"disabled null store": {&store.NullStore{}, false},
		"disabled sqlite":     {e.db, false},
		"unsupported store":   {&unsupportedStore{}, true},
	}
	for name, c := range cases {
		if readinessEpisodes(c.db, c.persistent, configured(rCluster), clock) != nil {
			t.Errorf("%s: episode source wired", name)
		}
	}
	if readinessEpisodes(e.db, true, nil, clock) != nil || readinessEpisodes(e.db, true, configured(rCluster), nil) != nil {
		t.Error("episode source wired without its checks")
	}
	srv := &server{clusterList: []string{rCluster}, db: &store.NullStore{}}
	if srv.readinessDeps().episode != nil {
		t.Error("NullStore server wired an episode source")
	}
}

// Each store outcome maps to one fixed stop, and no error text survives. An
// unconfigured or unnamed context never reaches the store.
func TestReadinessEpisodeSourceDiagnostics(t *testing.T) {
	now := rat(60)
	clock := func() time.Time { return now }
	cases := map[string]struct {
		store fakeEpisodes
		want  readinessStop
	}{
		"database error":   {fakeEpisodes{err: errors.New("SELECT failed: database is locked")}, stopEpisodeLookup},
		"wrapped sentinel": {fakeEpisodes{err: fmt.Errorf("x: %w", store.ErrEpisodeUnverified)}, stopEpisodeIncomplete},
		"no active record": {fakeEpisodes{err: store.ErrNoActiveEpisode}, stopEpisodeUnavailable},
		"ambiguous":        {fakeEpisodes{err: store.ErrEpisodeAmbiguous}, stopEpisodeAmbiguous},
		"unverified":       {fakeEpisodes{err: store.ErrEpisodeUnverified}, stopEpisodeIncomplete},
		"zero first seen":  {fakeEpisodes{}, stopEpisodeIncomplete},
		"future first":     {fakeEpisodes{episode: store.IncidentEpisode{FirstSeen: rat(61)}}, stopEpisodeIncomplete},
		"negative reopens": {fakeEpisodes{episode: store.IncidentEpisode{FirstSeen: rat(40), Reopens: -1}}, stopEpisodeIncomplete},
	}
	for name, c := range cases {
		source := readinessEpisodes(&c.store, true, configured(rCluster), clock)
		if got, stop := source(rCluster, rFingerprint); stop != c.want || got != (investigation.Episode{}) {
			t.Errorf("%s: %+v, %q; want %q", name, got, stop, c.want)
		}
	}
	f := &fakeEpisodes{episode: store.IncidentEpisode{FirstSeen: rat(40), Reopens: 2}}
	source := readinessEpisodes(f, true, configured(rCluster, ""), clock)
	if got, stop := source(rCluster, rFingerprint); stop != "" || !got.FirstSeen.Equal(rat(40)) || got.Reopens != 2 {
		t.Fatalf("valid episode %+v, %q", got, stop)
	}
	for c, want := range map[string]readinessStop{"": stopClusterAmbiguous, "cluster-b": stopForeignCluster,
		"current-context": stopForeignCluster} {
		if _, stop := source(c, rFingerprint); stop != want {
			t.Errorf("%q: %q, want %q", c, stop, want)
		}
	}
	if len(f.asked) != 1 || f.asked[0] != rCluster {
		t.Fatalf("store asked for %q", f.asked)
	}
}

// The store key is the raw configured context. A context removed from
// configuration has no episode, the display label "current-context" is its
// own key, the unnamed context is refused even with valid history, and no
// lookup falls back to another cluster holding the same fingerprint.
func TestReadinessEpisodeClusterIsolation(t *testing.T) {
	e := openEpisodeDB(t)
	for _, c := range []string{"", "cluster-a", "cluster-b", "cluster-c"} {
		e.detect(c)
	}
	e.reopen("cluster-a")
	e.reopen("cluster-b")
	e.reopen("cluster-b")
	srv := &server{clusterList: []string{"", "cluster-a", "cluster-c", "current-context"}, db: e.db, dbPersistent: true}
	source := srv.readinessDeps().episode
	want := func(c string, reopens int) investigation.Episode {
		t.Helper()
		got, stop := source(c, rFingerprint)
		stored, err := e.db.ActiveEpisode(c, rFingerprint)
		if stop != "" || err != nil || got.Reopens != reopens || !got.FirstSeen.Equal(stored.FirstSeen) {
			t.Fatalf("%q: %+v, %q (stored %+v, %v)", c, got, stop, stored, err)
		}
		return got
	}
	reject := func(c string, want readinessStop) {
		t.Helper()
		if got, stop := source(c, rFingerprint); stop != want || got != (investigation.Episode{}) {
			t.Fatalf("%q: %+v, %q; want %q", c, got, stop, want)
		}
	}
	want("cluster-a", 1)
	other := want("cluster-c", 0)
	reject("", stopClusterAmbiguous)                  // stored and active, but unproven
	reject("cluster-b", stopForeignCluster)           // removed from configuration, though still stored
	reject("current-context", stopEpisodeUnavailable) // a display label, configured but empty
	reject("cluster-x", stopForeignCluster)           // never configured
	reject(":", stopForeignCluster)                   // the planner key of "", never a store key

	e.resolve("cluster-a")
	reject("cluster-a", stopEpisodeUnavailable)
	if got := want("cluster-c", 0); got != other {
		t.Fatalf("cluster-c episode changed: %+v -> %+v", other, got)
	}
	if _, err := e.db.ActiveEpisode("cluster-b", rFingerprint); err != nil {
		t.Fatalf("cluster-b changed: %v", err)
	}
}

// Reproduction for the unnamed context: one record continues across two
// physical clusters. The dashboard scans the cluster behind "" (pod UID 1),
// kubeconfig's current context is switched and the dashboard restarted, and
// the other cluster (pod UID 2) has the same failing workload. The writer
// continues the first record, so the store's episode began on another
// cluster, and nothing persisted can tell. The source refuses "" while
// leaving persistence and the store's own answer unchanged.
func TestReadinessEpisodeUnnamedSpansClusters(t *testing.T) {
	e := openEpisodeDB(t)
	scan := func(uid string) *clusterScan {
		pod := readinessPodFixture()
		pod.UID = types.UID(uid)
		return readinessScan(t, "", []*corev1.Pod{pod}, []*corev1.Event{appProbe("e1", 40)})
	}
	first := &server{clusterList: []string{""}, states: map[string]*dashboardState{}, db: e.db, dbPersistent: true}
	if !persistAnalysis(first.getState(""), scan("uid-cluster-x"), time.Now(), func() bool { return true }) {
		t.Fatal("first persistence refused")
	}
	before, err := e.db.ActiveEpisode("", rFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	restarted := &server{clusterList: []string{""}, states: map[string]*dashboardState{}, db: e.db, dbPersistent: true}
	if !persistAnalysis(restarted.getState(""), scan("uid-cluster-y"), time.Now(), func() bool { return true }) {
		t.Fatal("second persistence refused")
	}
	after, err := e.db.ActiveEpisode("", rFingerprint)
	if err != nil || after != before {
		t.Fatalf("store episode %+v -> %+v, %v: the record should continue", before, after, err)
	}
	if got, stop := restarted.readinessDeps().episode("", rFingerprint); stop != stopClusterAmbiguous || got != (investigation.Episode{}) {
		t.Fatalf("unnamed episode %+v, %q", got, stop)
	}
}

// The writer persists under the raw context and the source reads the same
// key back. The unnamed key round-trips in storage but is refused.
func TestReadinessEpisodeWriterRoundTrip(t *testing.T) {
	e := openEpisodeDB(t)
	srv := &server{clusterList: []string{"", rCluster}, states: map[string]*dashboardState{},
		db: e.db, dbPersistent: true}
	for _, c := range []string{"", rCluster} {
		scan := readinessScan(t, c, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		if !persistAnalysis(srv.getState(c), scan, time.Now(), func() bool { return true }) {
			t.Fatalf("%q: persistence refused", c)
		}
	}
	rows, err := e.raw.Query(`SELECT cluster, status FROM incidents WHERE fingerprint = ? ORDER BY cluster`, rFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	var stored []string
	for rows.Next() {
		var c, status string
		if err := rows.Scan(&c, &status); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, c+"="+status)
	}
	rows.Close()
	if len(stored) != 2 || stored[0] != "=active" || stored[1] != rCluster+"=active" {
		t.Fatalf("writer keys %q", stored)
	}
	source := srv.readinessDeps().episode
	if got, stop := source(rCluster, rFingerprint); stop != "" || got.Reopens != 0 || got.FirstSeen.After(time.Now()) {
		t.Fatalf("named: %+v, %q", got, stop)
	}
	if _, stop := source("", rFingerprint); stop != stopClusterAmbiguous {
		t.Fatalf("unnamed: %q", stop)
	}
}

// snapshotFailingStore fails only the scan snapshot write, as a full disk or
// a locked database might, while incidents are still written.
type snapshotFailingStore struct{ *store.SQLiteStore }

func (snapshotFailingStore) WriteSnapshot(string, string, store.SnapshotData) error {
	return errors.New("snapshot write failed")
}

// persistAnalysis logs a failed snapshot and still writes incidents. Such an
// incident has no watermark of its own: it is verifiable only through an
// older snapshot of the same cluster key.
func TestReadinessEpisodeFailedSnapshotWrite(t *testing.T) {
	defer log.SetOutput(log.Writer())
	log.SetOutput(io.Discard)
	for _, prior := range []bool{false, true} {
		e := openEpisodeDB(t)
		if prior {
			if err := e.db.WriteSnapshot(rCluster, "earlier", store.SnapshotData{ScannedAt: time.Now().Add(-time.Hour)}); err != nil {
				t.Fatal(err)
			}
		}
		db := snapshotFailingStore{e.db}
		srv := &server{clusterList: []string{rCluster}, states: map[string]*dashboardState{}, db: db, dbPersistent: true}
		scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		if !persistAnalysis(srv.getState(rCluster), scan, time.Now(), func() bool { return true }) {
			t.Fatal("persistence refused")
		}
		want := stopEpisodeIncomplete
		if prior {
			want = ""
		}
		if _, stop := srv.readinessDeps().episode(rCluster, rFingerprint); stop != want {
			t.Errorf("prior snapshot %v: %q, want %q", prior, stop, want)
		}
	}
}
