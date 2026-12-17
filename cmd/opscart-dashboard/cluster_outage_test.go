package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// outageLiveness reports an outage in under a second (see DetectionBound).
var outageLiveness = acquisition.Liveness{
	Interval: 100 * time.Millisecond, Timeout: 300 * time.Millisecond, StaleAfter: 400 * time.Millisecond,
}

// stop makes the API disappear the way a stopped host does: new connections
// are refused and established ones drop. The listener closes first, so a
// reflector reconnecting at once cannot land on a live connection.
func (a *tlsKubeAPI) stop() {
	a.Listener.Close()
	a.CloseClientConnections()
}

// restart brings a stopped API back on the same address with the same
// handler and certificate, as when the host starts again.
func (a *tlsKubeAPI) restart(t *testing.T) {
	t.Helper()
	addr, handler := a.Listener.Addr().String(), a.Config.Handler
	a.CloseClientConnections() // a held watch would block Close
	a.Server.Close()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("relisten on %s: %v", addr, err)
	}
	next := httptest.NewUnstartedServer(handler)
	next.Listener.Close()
	next.Listener = l
	next.StartTLS()
	a.Server = next
	t.Cleanup(func() {
		next.CloseClientConnections() // held watches would block Close
		next.Close()
	})
}

// outageServer serves the named clusters: each in apis is a remote API over
// real TLS, every other one a local fake clientset.
func outageServer(t *testing.T, db store.Store, clusters []string, apis map[string]*tlsKubeAPI) *server {
	t.Helper()
	factories := map[string]kubeClientFactory{}
	for name, api := range apis {
		factories[name], _ = remoteFactory(t, api, &rotatingToken{})
	}
	srv := newServer(clusters, db, 0, false)
	srv.auth = &authConfig{username: "operator", password: "test-password", source: authSourceEnv}
	srv.liveness = outageLiveness
	srv.kubeClientFor = func(name string, c *apiCounters) (kubernetes.Interface, error) {
		if build, ok := factories[name]; ok {
			return build("remote", c)
		}
		return fake.NewSimpleClientset(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { stopStartup(t, cancel, srv) })
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	for _, name := range clusters {
		untilTrue(t, 20*time.Second, name+" to report", func() bool {
			return availabilityOf(srv, name).State == availReporting
		})
	}
	// client-go relists after a watch shorter than one second with no
	// events; real watches last minutes, so let these age past that.
	time.Sleep(1200 * time.Millisecond)
	return srv
}

func serve(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	req.SetBasicAuth("operator", "test-password")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func lastScanOf(srv *server, cluster string) time.Time {
	state := srv.getState(cluster)
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.observation.CompletedAt
}

func activeIncidents(t *testing.T, db store.Store, cluster string) int {
	t.Helper()
	items, _, err := db.QueryIncidents(store.IncidentFilter{Cluster: cluster, Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// End to end, the confirmed defect: a remote cluster that stops must turn
// Stale within the detection bound while keeping its last trustworthy data
// and scan time, nothing may refresh it back to Reporting, and it recovers
// on its own when the API returns. The local cluster is never affected.
func TestClusterOutageEndToEnd(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "outage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	api := newTLSKubeAPI(t)
	srv := outageServer(t, db, []string{"local", "remote"}, map[string]*tlsKubeAPI{"remote": api})
	state := srv.getState("remote")
	rt := state.acquisitionRuntime()
	mux := srv.newMux()

	t.Run("healthy idle cluster stays Reporting", func(t *testing.T) {
		deadline := time.Now().Add(3 * outageLiveness.DetectionBound())
		for time.Now().Before(deadline) {
			if av := availabilityOf(srv, "remote"); av.State != availReporting {
				t.Fatalf("idle remote became %+v", av)
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	trusted := rt.ClusterState().Latest()
	scanBefore, lastScan := state.scan, lastScanOf(srv, "remote")
	historyBefore, err := db.GetLatestSnapshot("remote")
	if err != nil || historyBefore == nil {
		t.Fatalf("setup: no history snapshot before the outage: %v", err)
	}
	api.stop()

	t.Run("becomes Stale within the detection bound", func(t *testing.T) {
		untilTrue(t, outageLiveness.DetectionBound()+2*time.Second, "remote to turn Stale", func() bool {
			av := availabilityOf(srv, "remote")
			return av.State == availStale && av.Reason == "Cluster unreachable"
		})
		if av := availabilityOf(srv, "local"); av.State != availReporting {
			t.Fatalf("local availability = %+v during the remote outage", av)
		}
	})

	t.Run("cached analysis cannot advance freshness", func(t *testing.T) {
		state.mu.Lock()
		state.lastPersistedAt = time.Time{} // persistence would otherwise be due
		state.mu.Unlock()
		for i := 0; i < 3; i++ { // clock ticks over the untrustworthy snapshot
			runAnalysisPass(state, rt.ClusterState().Latest(), srv.clusterList)
		}
		// A pass that read the trustworthy snapshot before the outage was
		// detected and finishes after it must not publish either.
		runAnalysisPass(state, trusted, srv.clusterList)
		if got := lastScanOf(srv, "remote"); !got.Equal(lastScan) {
			t.Fatalf("last scan moved from %s to %s during the outage", lastScan, got)
		}
		if state.scan != scanBefore {
			t.Fatal("a new scan was published from cached data")
		}
		if got := availabilityOf(srv, "remote").LastScan; !got.Equal(lastScan) {
			t.Fatalf("availability reports last scan %s, want %s", got, lastScan)
		}
	})

	t.Run("manual refresh cannot restore freshness", func(t *testing.T) {
		if rec := serve(t, mux, http.MethodPost, "/refresh?cluster=remote"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("refresh = %d %s, want 503", rec.Code, rec.Body.String())
		}
		rec := serve(t, mux, http.MethodGet, "/?cluster=remote")
		if rec.Header().Get("X-OpsCart-Data-Status") != "stale" ||
			rec.Header().Get("X-OpsCart-Last-Scan") != lastScan.UTC().Format(time.RFC3339) {
			t.Fatalf("overview headers = %v, want stale with the pre-outage scan time", rec.Header())
		}
		if !strings.Contains(rec.Body.String(), "Stale data.") {
			t.Fatal("overview page lacks the stale notice")
		}
		if av := availabilityOf(srv, "remote"); av.State != availStale || !av.LastScan.Equal(lastScan) {
			t.Fatalf("availability = %+v after refresh attempts", av)
		}
	})

	t.Run("incidents and history are not written from cached evidence", func(t *testing.T) {
		incident := store.IncidentData{Fingerprint: "apps/Deployment/web/crashloop", Namespace: "apps",
			Resource: "web", IssueType: "crashloop", Severity: "critical"}
		if err := db.UpsertIncidents("remote", "seed", []store.IncidentData{incident}); err != nil {
			t.Fatal(err)
		}
		state.mu.Lock()
		state.lastPersistedAt = time.Time{}
		state.mu.Unlock()
		runAnalysisPass(state, rt.ClusterState().Latest(), srv.clusterList)
		runAnalysisPass(state, trusted, srv.clusterList)
		if got := activeIncidents(t, db, "remote"); got != 1 {
			t.Fatalf("%d active incidents, want the open one kept", got)
		}
		after, err := db.GetLatestSnapshot("remote")
		if err != nil || !after.ScannedAt.Equal(historyBefore.ScannedAt) {
			t.Fatalf("a history snapshot was written during the outage: %v %v", after, err)
		}
	})

	t.Run("new AI analysis is refused", func(t *testing.T) {
		rec := httptest.NewRecorder()
		if srv.requireReportingClusterForAI(rec, "remote") {
			t.Fatal("AI gate allowed a stale cluster")
		}
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), aiReasonClusterNotReporting) {
			t.Fatalf("AI refusal = %d %s", rec.Code, rec.Body.String())
		}
		if !srv.requireReportingClusterForAI(httptest.NewRecorder(), "local") {
			t.Fatal("the reporting cluster's AI must stay available")
		}
	})

	t.Run("fleet and health keep serving", func(t *testing.T) {
		if rec := serve(t, mux, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
			t.Fatalf("/healthz = %d", rec.Code)
		}
		rec := serve(t, mux, http.MethodGet, "/fleet")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "1 reporting") {
			t.Fatalf("fleet = %d, want one cluster reporting", rec.Code)
		}
	})

	t.Run("diagnostics report acquisition health without endpoints", func(t *testing.T) {
		rec := serve(t, mux, http.MethodGet, "/settings/diagnostics?cluster=remote")
		body := rec.Body.String()
		if rec.Code != http.StatusOK {
			t.Fatalf("diagnostics = %d", rec.Code)
		}
		for _, want := range []string{"Acquisition Health", "Acquisition state: <strong>DEGRADED",
			"Failure category: <strong>Cluster unreachable", "Degraded resource kinds: <strong>", "Pods"} {
			if !strings.Contains(body, want) {
				t.Fatalf("diagnostics missing %q", want)
			}
		}
		host := strings.TrimPrefix(api.URL, "https://")
		for _, secret := range []string{host, "Bearer", "token-"} {
			if strings.Contains(body, secret) {
				t.Fatalf("diagnostics expose %q", secret)
			}
		}
	})

	t.Run("recovers to Reporting when the API returns", func(t *testing.T) {
		api.restart(t)
		untilTrue(t, 90*time.Second, "remote to report again", func() bool {
			return availabilityOf(srv, "remote").State == availReporting
		})
		if got := lastScanOf(srv, "remote"); !got.After(lastScan) {
			t.Fatalf("last scan %s did not advance after recovery", got)
		}
	})
}

// With every cluster down the process keeps serving: health stays OK and the
// fleet and aggregate Nodes pages show each cluster's availability instead of
// zero workloads.
func TestAllClustersDownKeepsDashboardServing(t *testing.T) {
	apis := map[string]*tlsKubeAPI{"east": newTLSKubeAPI(t), "west": newTLSKubeAPI(t)}
	srv := outageServer(t, store.NullStore{}, []string{"east", "west"}, apis)
	for _, api := range apis {
		api.stop()
	}
	for name := range apis {
		untilTrue(t, outageLiveness.DetectionBound()+2*time.Second, name+" to turn Stale", func() bool {
			return availabilityOf(srv, name).State == availStale
		})
	}
	mux := srv.newMux()
	if rec := serve(t, mux, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("/healthz = %d", rec.Code)
	}
	fleet := serve(t, mux, http.MethodGet, "/fleet")
	if fleet.Code != http.StatusOK || !strings.Contains(fleet.Body.String(), "0 reporting") {
		t.Fatalf("fleet = %d, want zero reporting", fleet.Code)
	}
	nodes := serve(t, mux, http.MethodGet, "/infrastructure?scope=all")
	body := nodes.Body.String()
	if nodes.Code != http.StatusServiceUnavailable || !strings.Contains(body, "2 of 2 clusters not reporting") ||
		!strings.Contains(body, "Node inventory unavailable") {
		t.Fatalf("aggregate nodes = %d, want both clusters listed as not reporting", nodes.Code)
	}
}

// Analysis passes racing an outage never publish after acquisition turns
// untrustworthy: once the outage is visible, the last scan time is frozen.
func TestAnalysisRacingOutageNeverPublishesAfterIt(t *testing.T) {
	api := newTLSKubeAPI(t)
	srv := outageServer(t, store.NullStore{}, []string{"local", "remote"}, map[string]*tlsKubeAPI{"remote": api})
	state := srv.getState("remote")
	rt := state.acquisitionRuntime()

	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					runAnalysisPass(state, rt.ClusterState().Latest(), srv.clusterList)
				}
			}
		}()
	}
	api.stop()
	untilTrue(t, outageLiveness.DetectionBound()+2*time.Second, "acquisition to degrade", func() bool {
		return !rt.ClusterState().Latest().Trustworthy()
	})
	// Passes already past their last trust check may still finish; wait out
	// that window, then the scan time must not move again.
	time.Sleep(200 * time.Millisecond)
	frozen := lastScanOf(srv, "remote")
	time.Sleep(300 * time.Millisecond)
	close(done)
	wg.Wait()
	if got := lastScanOf(srv, "remote"); !got.Equal(frozen) {
		t.Fatalf("last scan advanced from %s to %s after the outage", frozen, got)
	}
	if got := rt.ClusterState().Latest().Acquisition(); got == clusterstate.AcquisitionHealthy {
		t.Fatal("acquisition healthy during the outage")
	}
}
