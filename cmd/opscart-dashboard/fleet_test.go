package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

func TestFleetLandingAndScopedSearch(t *testing.T) {
	s := server{clusterList: []string{"first", "second"}, states: map[string]*dashboardState{"first": {scan: &clusterScan{AllWorkloads: []models.WorkloadRef{{Namespace: "jobs", Name: "example"}}}, observation: scanObservation{CompletedAt: time.Now()}}}}
	for _, path := range []string{"/", "/fleet?q=example"} {
		w := httptest.NewRecorder()
		s.handleFleet(w, httptest.NewRequest("GET", path, nil))
		html := w.Body.String()
		if w.Code != 200 || !strings.Contains(html, "2 clusters · 1 reporting · 1 stale") {
			t.Fatalf("fleet status %d: %.180s", w.Code, html)
		}
		if path != "/" && !strings.Contains(html, "/incidents?cluster=first&amp;ns=jobs&amp;q=example") {
			t.Fatal("workload search lost cluster scope")
		}
	}
	row := fleetSummary("first", &clusterScan{}, time.Now().Add(-4*dashboardScanInterval), time.Now())
	if row.Reporting || row.Status != "Stale" {
		t.Fatalf("old scan: %+v", row)
	}
	w := httptest.NewRecorder()
	s.handleOverviewPage(w, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(w.Body.String(), "<h1>Fleet overview</h1>") {
		t.Fatal("unscoped landing did not render fleet")
	}
}
