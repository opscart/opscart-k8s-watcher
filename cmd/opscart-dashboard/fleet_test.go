package main

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestFleetLandingAndScopedSearch(t *testing.T) {
	s := server{clusterList: []string{"first", "second"}, states: map[string]*dashboardState{"first": {scan: &clusterScan{AllWorkloads: []models.WorkloadRef{{Namespace: "jobs", Name: "example"}}}, observation: scanObservation{CompletedAt: time.Now()}}}}
	for _, path := range []string{"/", "/fleet?q=example"} {
		w := httptest.NewRecorder()
		s.handleFleet(w, httptest.NewRequest("GET", path, nil))
		html := w.Body.String()
		if w.Code != 200 || !strings.Contains(html, "2 clusters · 1 reporting · 0 stale · 1 connecting") {
			t.Fatalf("fleet status %d: %.180s", w.Code, html)
		}
		if !strings.Contains(html, `<strong class="zero">0</strong>`) || strings.Contains(html, "<strong>0</strong>") {
			t.Fatal("zero summary counts must carry the muted class")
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

func TestFleetRendersStatusMarkupAndTrendHistory(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().Truncate(time.Second)
	// alpha: exactly one observation; beta: two adjacent hours, a gap, one more.
	snapshots := []struct {
		cluster string
		age     time.Duration
		count   int
	}{{"alpha", 30 * time.Minute, 4}, {"beta", 5*time.Hour + 30*time.Minute, 1}, {"beta", 4*time.Hour + 30*time.Minute, 2}, {"beta", 30 * time.Minute, 0}}
	for i, s := range snapshots {
		if err := db.WriteSnapshot(s.cluster, fmt.Sprint(i), store.SnapshotData{ScannedAt: now.Add(-s.age), CriticalCount: s.count}); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(condition string) *clusterScan {
		return &clusterScan{nodeHealth: []models.NodeConditionFinding{{NodeName: "node-1", ConditionType: condition, ConditionStatus: "False"}}}
	}
	long := strings.Repeat("long-cluster-name-", 4) + "end"
	s := server{db: db, clusterList: []string{"alpha", "beta", "gamma", long}, states: map[string]*dashboardState{
		"alpha": {scan: scan("Ready"), observation: scanObservation{CompletedAt: now}},
		"beta":  {scan: scan("DiskPressure"), observation: scanObservation{CompletedAt: now}},
		"gamma": {scan: &clusterScan{}, observation: scanObservation{CompletedAt: now}},
	}}
	w := httptest.NewRecorder()
	s.handleFleet(w, httptest.NewRequest("GET", "/fleet", nil))
	html := w.Body.String()

	for _, want := range []string{
		`data-asof="` + fmt.Sprint(now.Unix()), // window end used to label hourly buckets
		`<td class="num crit">1</td>`,          // nonzero critical gets a semantic class
		`<td class="num zero">0</td>`,          // zero stays muted
		`<td class="num high">1</td>`,
		`<td class="num zero">—</td>`, // unreported cluster: muted dash, never a fabricated zero
		`<span class="fleet-badge"><i aria-hidden="true"></i>Critical</span>`,
		`<td class="go" aria-hidden="true">`, // drill-down chevron
		`title="` + long + `"`,               // full name stays reachable
		`<strong>1</strong>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("fleet page missing %q", want)
		}
	}

	history := func(cluster string) string {
		row := html[strings.Index(html, `data-name="`+cluster+`"`):]
		start := strings.Index(row, `data-history="`) + len(`data-history="`)
		return row[start : start+strings.Index(row[start:], `"`)]
	}
	if got := strings.Fields(history("alpha")); got[23] != "4" || strings.Count(strings.Join(got, " "), "-") != 23 {
		t.Errorf("alpha history = %v, want a single observation at the latest hour", got)
	}
	beta := strings.Fields(history("beta"))
	if beta[18] != "1" || beta[19] != "2" || beta[20] != "-" || beta[23] != "0" {
		t.Errorf("beta history = %v, want 1,2 then a gap, then 0 (zero is an observation)", beta)
	}
	if got := strings.Fields(history("gamma")); strings.Count(strings.Join(got, " "), "-") != 24 {
		t.Errorf("gamma history = %v, want no observations and none invented", got)
	}
}
