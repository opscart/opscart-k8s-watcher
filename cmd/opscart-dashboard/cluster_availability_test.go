package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/kubernetes/fake"
)

// A raw error full of detail that must never reach a user.
const sensitiveDetail = "https://api.sensitive-host.invalid:6443 bearer synthetic-token-value"

func TestAvailabilityStates(t *testing.T) {
	now := time.Now()
	fresh := &clusterScan{}
	for _, tt := range []struct {
		name       string
		setup      func(*dashboardState)
		wantState  string
		wantReason string
	}{
		{"never started", func(*dashboardState) {}, availConnecting, ""},
		{"client construction failing", func(s *dashboardState) { s.initFailure = failureClientConfig }, availUnavailable, "Client configuration error"},
		{"credential provider failing", func(s *dashboardState) { s.initFailure = acquisition.FailureCredential }, availUnavailable, "Credential unavailable"},
		{"synchronization never completes", func(s *dashboardState) {
			s.acquisition = acquisition.NewRuntime("x", fake.NewSimpleClientset())
			s.startedAt = now.Add(-2 * acquisitionSyncTimeout)
		}, availUnavailable, "Synchronization incomplete"},
		{"still within the sync grace period", func(s *dashboardState) {
			s.acquisition = acquisition.NewRuntime("x", fake.NewSimpleClientset())
			s.startedAt = now.Add(-time.Second)
		}, availConnecting, ""},
		{"recent scan", func(s *dashboardState) { s.scan, s.observation.CompletedAt = fresh, now.Add(-time.Second) }, availReporting, ""},
		{"old scan", func(s *dashboardState) { s.scan, s.observation.CompletedAt = fresh, now.Add(-2*staleAfter) }, availStale, ""},
		{"recent scan but acquisition failing", func(s *dashboardState) {
			s.scan, s.observation.CompletedAt, s.initFailure = fresh, now.Add(-time.Second), acquisition.FailureAuthentication
		}, availStale, "Authentication failed"},
		{"scan predates the latest recovery", func(s *dashboardState) {
			s.scan, s.observation.CompletedAt = fresh, now.Add(-time.Second)
			s.acquisition = runtimeIn(clusterstate.AcquisitionHealthy)
		}, availStale, "Synchronization incomplete"},
		{"scan completed after the latest recovery", func(s *dashboardState) {
			s.acquisition = runtimeIn(clusterstate.AcquisitionHealthy)
			s.scan, s.observation.CompletedAt = fresh, time.Now()
		}, availReporting, ""},
		{"acquisition untrustworthy without a failure category", func(s *dashboardState) {
			s.acquisition = runtimeIn(clusterstate.AcquisitionResyncing)
			s.scan, s.observation.CompletedAt = fresh, time.Now()
		}, availStale, "Synchronization incomplete"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			state := &dashboardState{ctx: "x"}
			tt.setup(state)
			got := state.availability(now)
			if got.State != tt.wantState || got.Reason != tt.wantReason {
				t.Fatalf("availability = %+v, want %s / %q", got, tt.wantState, tt.wantReason)
			}
		})
	}
}

// runtimeIn returns an unstarted runtime whose latest snapshot is in state,
// entered just now.
func runtimeIn(state clusterstate.AcquisitionState) *acquisition.Runtime {
	rt := acquisition.NewRuntime("x", fake.NewSimpleClientset())
	rt.ClusterState().SetAcquisitionState(state)
	rt.ClusterState().Publish()
	return rt
}

func TestClientErrorClassificationNeverCarriesRawText(t *testing.T) {
	if got := classifyClientError(errors.New(sensitiveDetail)); got != failureClientConfig {
		t.Fatalf("class = %q", got)
	}
	for _, f := range []acquisition.Failure{failureClientConfig, acquisition.FailureCredential, acquisition.FailureAuthentication,
		acquisition.FailurePermission, acquisition.FailureUnreachable, acquisition.FailureUnknown} {
		if label := failureLabel(f); label == "" || strings.Contains(label, "sensitive") {
			t.Errorf("label for %q = %q", f, label)
		}
	}
}

func multiClusterServer(t *testing.T, fx *clusterFixture, clusters ...string) *server {
	t.Helper()
	ns := map[string]string{}
	for _, c := range clusters {
		ns[c] = "ns-" + c
	}
	return testServer(clusters, fx.factory(ns), &retryClock{})
}

// startAcquisitionForTest starts acquisition and, at test end, cancels it and
// waits for every background goroutine — cancellation must come first, or the
// wait would block on retries that only end with the context.
func startAcquisitionForTest(t *testing.T, srv *server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { stopStartup(t, cancel, srv) })
	srv.startAcquisitionRuntimes(ctx)
}

func TestUnavailableClusterShowsFriendlyPageNotRaw500(t *testing.T) {
	fx := newClusterFixture()
	fx.failBuild("remote", errors.New(sensitiveDetail))
	srv := multiClusterServer(t, fx, "local", "remote")
	startAcquisitionForTest(t, srv)

	rec := httptest.NewRecorder()
	srv.handleOverviewPage(rec, httptest.NewRequest("GET", "/?cluster=remote", nil))
	body := rec.Body.String()

	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("status = %d retry-after=%q, want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
	for _, want := range []string{"Unavailable", "Client configuration error", "Other clusters are not affected", `/?cluster=local`, `href="/fleet"`} {
		if !strings.Contains(body, want) {
			t.Errorf("unavailable page missing %q", want)
		}
	}
	for _, leaked := range []string{"sensitive-host", "synthetic-token-value", "scan failed", "acquisition unavailable"} {
		if strings.Contains(body, leaked) {
			t.Errorf("unavailable page leaks %q", leaked)
		}
	}
}

func TestUnavailableClusterAPIKeepsErrorSemantics(t *testing.T) {
	fx := newClusterFixture()
	fx.failBuild("remote", errors.New(sensitiveDetail))
	srv := multiClusterServer(t, fx, "local", "remote")
	startAcquisitionForTest(t, srv)

	for _, tt := range []struct {
		method, path string
		call         func(http.ResponseWriter, *http.Request)
	}{
		{"GET", "/api/report?cluster=remote", srv.handleReportJSON},
		{"POST", "/refresh?cluster=remote", srv.handleRefresh},
	} {
		rec := httptest.NewRecorder()
		tt.call(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s %s = %d %q, want JSON 503", tt.method, tt.path, rec.Code, rec.Header().Get("Content-Type"))
		}
		if body := rec.Body.String(); !strings.Contains(body, `"availability":"Unavailable"`) || strings.Contains(body, "sensitive") {
			t.Fatalf("%s %s body = %s", tt.method, tt.path, body)
		}
	}
}

func staleServer(t *testing.T) *server {
	t.Helper()
	srv := newServer([]string{"a", "b"}, nil, 0, false)
	old := time.Now().Add(-10 * time.Minute).UTC()
	srv.getState("a").scan = &clusterScan{}
	srv.getState("a").observation.CompletedAt = old
	srv.getState("b").scan = &clusterScan{}
	srv.getState("b").observation.CompletedAt = time.Now()
	return srv
}

func TestStaleClusterPagesCarryProminentNoticeWithLastScanTime(t *testing.T) {
	srv := staleServer(t)
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><main class="main"><h1>Overview</h1></main></body></html>`)
	})
	handler := srv.withStaleNotice(page)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/?cluster=a", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, "not newly collected evidence") {
		t.Fatalf("stale page has no notice: %s", body)
	}
	if !strings.Contains(body, srv.getState("a").observation.CompletedAt.UTC().Format("2006-01-02 15:04:05")) {
		t.Fatalf("notice omits the last successful scan time: %s", body)
	}
	if strings.Index(body, "cluster-banner") > strings.Index(body, "<h1>Overview</h1>") {
		t.Fatal("notice must precede the page content")
	}
	if rec.Header().Get("X-OpsCart-Data-Status") != "stale" || rec.Header().Get("X-OpsCart-Last-Scan") == "" {
		t.Fatalf("stale headers missing: %v", rec.Header())
	}

	for _, tt := range []struct{ name, path string }{{"reporting cluster", "/?cluster=b"}, {"fleet overview", "/fleet"}, {"static asset", "/static/fleet.css"}} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", tt.path, nil))
		if strings.Contains(rec.Body.String(), "cluster-banner") || rec.Header().Get("X-OpsCart-Data-Status") != "" {
			t.Errorf("%s must not be marked stale", tt.name)
		}
	}
}

func TestStaleAPIResponsesKeepTheirBodyAndGainHeaders(t *testing.T) {
	srv := staleServer(t)
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	})
	rec := httptest.NewRecorder()
	srv.withStaleNotice(api).ServeHTTP(rec, httptest.NewRequest("GET", "/api/summary?cluster=a", nil))
	if rec.Body.String() != `{"ok":true}` || rec.Header().Get("X-OpsCart-Data-Status") != "stale" {
		t.Fatalf("api response = %q %v", rec.Body.String(), rec.Header())
	}
}

func TestFleetNeverShowsUnreportingClusterAsHealthy(t *testing.T) {
	now := time.Now()
	srv := newServer([]string{"ok", "old", "denied", "booting"}, nil, 0, false)
	srv.getState("ok").scan, srv.getState("ok").observation.CompletedAt = &clusterScan{}, now
	srv.getState("old").scan, srv.getState("old").observation.CompletedAt = &clusterScan{nodeHealth: []models.NodeConditionFinding{{ConditionType: "Ready"}}}, now.Add(-time.Hour)
	srv.getState("denied").initFailure = acquisition.FailurePermission

	rec := httptest.NewRecorder()
	srv.handleFleet(rec, httptest.NewRequest("GET", "/fleet", nil))
	html := rec.Body.String()
	row := func(name string) string {
		start := strings.Index(html, `data-name="`+name+`"`)
		return html[start : start+strings.Index(html[start:], "</tr>")]
	}

	for name, want := range map[string]string{"ok": "Healthy", "old": "Stale", "denied": "Unavailable", "booting": "Connecting"} {
		if !strings.Contains(row(name), `data-status="`+want+`"`) {
			t.Errorf("%s row not marked %s: %s", name, want, row(name))
		}
	}
	for _, name := range []string{"old", "denied", "booting"} {
		r := row(name)
		if strings.Contains(r, `class="num crit"`) || strings.Contains(r, `class="num high"`) || strings.Contains(r, ">0</td>") || strings.Contains(r, "Healthy") {
			t.Errorf("%s row shows incident data or health for a cluster that is not reporting: %s", name, r)
		}
		if strings.Count(r, "—") < 2 {
			t.Errorf("%s row should show no incident counts: %s", name, r)
		}
	}
	if !strings.Contains(row("denied"), "Permission denied") {
		t.Error("unavailable row omits its sanitized reason")
	}
	for _, want := range []string{"1 reporting", "1 stale", "1 connecting", "1 unavailable"} {
		if !strings.Contains(html, want) {
			t.Errorf("heading missing %q", want)
		}
	}
}

func TestUnauthorizedListSurfacesAsAuthenticationFailed(t *testing.T) {
	fx := newClusterFixture()
	fx.failList("remote", apierrors.NewUnauthorized(sensitiveDetail))
	srv := multiClusterServer(t, fx, "local", "remote")
	startAcquisitionForTest(t, srv)

	untilTrue(t, 10*time.Second, "remote to report authentication failure", func() bool {
		av := availabilityOf(srv, "remote")
		return av.State == availUnavailable && av.Reason == "Authentication failed"
	})
}
