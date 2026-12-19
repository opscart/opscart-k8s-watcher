package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
)

// The executor runs through the production readinessDeps: the real episode
// source over a temporary SQLite store, the published scan, availability,
// the production reader against the counting synthetic API, and the real
// clock. Only the authorizer is a test double; production has none.

type episodeRun struct {
	e    *episodeDB
	api  *fakeAPI
	deps readinessDeps
	req  readinessRequest
}

func newEpisodeRun(t *testing.T) *episodeRun {
	t.Helper()
	return newEpisodeRunFor(t, rCluster)
}

// newEpisodeRunFor binds the request to the stored episode of cluster's
// fixture incident, as a caller would before starting.
func newEpisodeRunFor(t *testing.T, cluster string) *episodeRun {
	t.Helper()
	e := openEpisodeDB(t)
	e.detect(cluster)
	h := newExecHarness(t, cluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("one", 40)})
	api := newFakeAPI(t)
	api.logReply = func(*http.Request) *http.Response { return textReply(http.StatusOK, appLog) }
	srv := &server{clusterList: []string{cluster}, states: map[string]*dashboardState{},
		db: e.db, dbPersistent: true, logsEnabled: true, kubeConfigFor: api.resolve}
	state := srv.getState(cluster)
	state.scan, state.observation.CompletedAt = h.scan, time.Now()
	d := srv.readinessDeps()
	if d.authorize != nil || d.episode == nil {
		t.Fatal("production wiring: authorizer present or episode source missing")
	}
	stored, err := e.db.ActiveEpisode(cluster, rFingerprint)
	if err != nil {
		t.Fatalf("no stored episode for the fixture incident: %v", err)
	}
	req := readinessRequestFixture()
	req.cluster = cluster
	req.episode = investigation.Episode{FirstSeen: stored.FirstSeen, Reopens: stored.Reopens}
	return &episodeRun{e: e, api: api, deps: d, req: req}
}

// approve installs a test-only authorizer.
func (r *episodeRun) approve() *episodeRun {
	r.deps.authorize = func(c investigation.Check, _ readinessPin) bool { return c == investigation.CheckCurrentLog }
	return r
}

func (r *episodeRun) run(t *testing.T) readinessRun {
	t.Helper()
	return executeReadiness(t.Context(), r.deps, r.req)
}

// assertNoRequests checks that no client was configured and nothing was sent.
func assertNoRequests(t *testing.T, r *episodeRun, run readinessRun) {
	t.Helper()
	if r.api.count() != 0 || len(r.api.resolved) != 0 || run.usage.Requests != 0 {
		t.Fatalf("stop %s sent %d requests, resolved %q, usage %+v", run.stop, r.api.count(), r.api.resolved, run.usage)
	}
}

// assertNoInternals checks that the presentation carries no identifier,
// store detail or log content.
func assertNoInternals(t *testing.T, run readinessRun) {
	t.Helper()
	b, err := json.Marshal(run.presentation())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{rCluster, rFingerprint, rNamespace, rPod, rUID, rSentinel, "cid-app",
		"checkout", "sql", "SELECT", "database", "store:", "incident", "first_seen", apiBearer} {
		if strings.Contains(string(b), s) {
			t.Fatalf("presentation carries %q: %s", s, b)
		}
	}
}

func TestReadinessEpisodeExecMatchingEpisode(t *testing.T) {
	r := newEpisodeRun(t).approve()
	run := r.run(t)
	if run.stop != stopCollected || run.discarded || run.final == nil {
		t.Fatalf("stop %s discarded %v", run.stop, run.discarded)
	}
	if got := wirePaths(r.api); !slices.Equal(got, []string{"", "/log", ""}) {
		t.Fatalf("requests %v", got)
	}
	if run.usage.Requests != 3 || r.api.count() != 3 || run.usage.LogBytes != int64(len(appLog)) {
		t.Fatalf("usage %+v wire %d", run.usage, r.api.count())
	}
	if !run.pin.episode.FirstSeen.Equal(r.req.episode.FirstSeen) || run.pin.episode.Reopens != 0 {
		t.Fatalf("pinned episode %+v", run.pin.episode)
	}
	assertNoInternals(t, run)
}

// Without a trusted authorizer the production wiring plans and stops before
// any client is configured.
func TestReadinessEpisodeExecNoProductionAuthorizer(t *testing.T) {
	r := newEpisodeRun(t)
	run := r.run(t)
	if run.stop != stopApprovalMissing || run.initial.Next == nil ||
		run.initial.Next.Check != investigation.CheckCurrentLog {
		t.Fatalf("stop %s", run.stop)
	}
	assertNoRequests(t, r, run)
}

// An episode that is no longer the bound one stops the run before any
// request; an absorbed flap is the same episode and proceeds.
func TestReadinessEpisodeExecBeforeCollection(t *testing.T) {
	cases := []struct {
		name  string
		setup func(r *episodeRun)
		stop  readinessStop
	}{
		{"resolved", func(r *episodeRun) { r.e.resolve(rCluster) }, stopEpisodeUnavailable},
		{"reopened", func(r *episodeRun) { r.e.reopen(rCluster) }, stopEpisodeChanged},
		{"request names a prior episode", func(r *episodeRun) {
			r.e.reopen(rCluster)
			r.req.episode.Reopens = 0 // the episode before the reopen
		}, stopEpisodeChanged},
		{"request names no episode", func(r *episodeRun) { r.req.episode = investigation.Episode{} }, stopEpisodeChanged},
		{"history unverifiable", func(r *episodeRun) {
			r.e.exec(`DELETE FROM incident_events WHERE event_type = 'DETECTED'`)
		}, stopEpisodeIncomplete},
		{"history pruned", func(r *episodeRun) {
			r.e.exec(`UPDATE cluster_snapshots SET scanned_at = scanned_at + 7200`)
		}, stopEpisodeIncomplete},
		{"store closed", func(r *episodeRun) { r.e.db.Close() }, stopEpisodeLookup},
		{"absorbed flap", func(r *episodeRun) { r.e.resolve(rCluster); r.e.write(rCluster) }, stopCollected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newEpisodeRun(t).approve()
			c.setup(r)
			run := r.run(t)
			if run.stop != c.stop {
				t.Fatalf("stop %s, want %s", run.stop, c.stop)
			}
			if c.stop != stopCollected {
				assertNoRequests(t, r, run)
				if run.outcome != collectSkipped || run.discarded {
					t.Fatalf("outcome %s discarded %v", run.outcome, run.discarded)
				}
			}
			assertNoInternals(t, run)
		})
	}
}

// Changes while the run is in flight. Request 1 is the pre-read pod lookup,
// 2 the log read and 3 the post-read lookup; the hook runs before each is
// answered. A change before the read stops it unread. A change during the
// read discards the result before the planner sees it. A refreshed last-seen
// is the same episode.
func TestReadinessEpisodeExecDuringCollection(t *testing.T) {
	cases := []struct {
		name      string
		at        int
		change    func(r *episodeRun)
		stop      readinessStop
		requests  int
		discarded bool
	}{
		{"resolved between pre-read checks", 1, func(r *episodeRun) { r.e.resolve(rCluster) }, stopEpisodeUnavailable, 1, false},
		{"reopened between pre-read checks", 1, func(r *episodeRun) { r.e.reopen(rCluster) }, stopEpisodeChanged, 1, false},
		{"resolved during the read", 2, func(r *episodeRun) { r.e.resolve(rCluster) }, stopEpisodeUnavailable, 3, true},
		{"reopened during the read", 2, func(r *episodeRun) { r.e.reopen(rCluster) }, stopEpisodeChanged, 3, true},
		{"store failed during the read", 2, func(r *episodeRun) { r.e.db.Close() }, stopEpisodeLookup, 3, true},
		{"last seen refreshed during the read", 2, func(r *episodeRun) { r.e.write(rCluster) }, stopCollected, 3, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newEpisodeRun(t).approve()
			r.api.hook = func(n int, _ *http.Request) {
				if n == c.at {
					c.change(r)
				}
			}
			run := r.run(t)
			if run.stop != c.stop || run.discarded != c.discarded {
				t.Fatalf("stop %s discarded %v", run.stop, run.discarded)
			}
			if r.api.count() != c.requests || run.usage.Requests != c.requests {
				t.Fatalf("wire %d usage %+v, want %d", r.api.count(), run.usage, c.requests)
			}
			if c.discarded && (run.final != nil || run.outcome != collectLines) {
				t.Fatalf("discarded read reassessed %v outcome %s", run.final != nil, run.outcome)
			}
			if c.at == 1 && slices.Contains(wirePaths(r.api), "/log") {
				t.Fatal("log read after the episode changed")
			}
			p := run.presentation()
			if c.discarded && (p.Reassessed || !p.Discarded || p.Partial) {
				t.Fatalf("presentation %+v", p)
			}
			assertNoInternals(t, run)
			r.api.assertClosed(t)
		})
	}
}

// The unnamed context stops before any request even with an approval and a
// stored, active episode: its physical cluster is unproven.
func TestReadinessEpisodeExecUnnamedContext(t *testing.T) {
	r := newEpisodeRunFor(t, "").approve()
	run := r.run(t)
	if run.stop != stopClusterAmbiguous || run.initial.Next == nil {
		t.Fatalf("stop %s", run.stop)
	}
	assertNoRequests(t, r, run)
	assertNoInternals(t, run)
}
