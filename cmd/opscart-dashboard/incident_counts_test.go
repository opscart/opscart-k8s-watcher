package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func crashPod(name, status string) analyzer.StalePod {
	return analyzer.StalePod{Name: name, Namespace: "shop", Kind: analyzer.StalePodZombie, Status: status, Severity: "critical", RestartCount: 5}
}

func countsDB(t *testing.T) store.Store {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "counts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func scanWith(now time.Time, pods []analyzer.StalePod, nodes ...models.NodeConditionFinding) *clusterScan {
	return &clusterScan{
		report:     &models.CloudCostReport{Timestamp: now, ClusterName: "prod"},
		wasteAudit: &analyzer.WasteAudit{ScannedAt: now, StalePods: pods},
		nodeHealth: nodes,
	}
}

func activeCritical(t *testing.T, db store.Store, cluster string) int {
	t.Helper()
	items, err := queryAllIncidentSummaries(db, store.IncidentFilter{Cluster: cluster, Status: "active", Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// Live critical findings are one number on every surface that shows them,
// for the same snapshot. The Incidents registry counts something different —
// open incident records, one per workload and classification, including
// records retained after their finding disappeared — so it is allowed (and
// expected) to differ; it must just be labelled as that.
func TestLiveCriticalCountsAgreeAcrossSurfaces(t *testing.T) {
	now := time.Now()
	db := countsDB(t)
	// Three live critical pods in two workloads, plus one live critical node
	// and one live high node condition.
	scan := scanWith(now,
		[]analyzer.StalePod{
			crashPod("api-7d9f8c6b5-aaaaa", "CrashLoopBackOff"),
			crashPod("api-7d9f8c6b5-bbbbb", "CrashLoopBackOff"),
			crashPod("worker-5c6d7e8f9-ccccc", "CrashLoopBackOff"),
		},
		models.NodeConditionFinding{NodeName: "node-live", ConditionType: "Ready", ConditionStatus: "False"},
		models.NodeConditionFinding{NodeName: "node-live", ConditionType: "DiskPressure", ConditionStatus: "True"},
	)
	// Retained open incidents whose findings are no longer observed: a node
	// and a workload.
	if err := db.UpsertIncidents("prod", "earlier-scan", []store.IncidentData{
		{Fingerprint: store.Fingerprint("cluster", "Node", "node-gone", "Ready"), Resource: "node-gone", IssueType: "Ready", Severity: "critical", DetailsJSON: `{}`},
		{Fingerprint: store.WorkloadFingerprintForPod("shop", "billing-6b7c8d9e0-zzzzz", store.IssueCrashLoop), Namespace: "shop", Resource: "billing-6b7c8d9e0-zzzzz", IssueType: store.IssueCrashLoop, Severity: "critical", DetailsJSON: `{}`},
	}); err != nil {
		t.Fatal(err)
	}
	state := &dashboardState{ctx: "prod", db: db, scan: scan, observation: scanObservation{CompletedAt: now}, costAnalyzer: nil}
	persistAnalysis(state, scan, now, alwaysTrusted)

	const live = 4 // 3 pods + 1 node, regardless of workload grouping
	sidebar := countCriticalIssues(scan)
	fleetRow := fleetSummary("prod", scan, now, now)
	overview := buildOverviewData(scan, "prod", []string{"prod", "other"}, db, now.Add(-time.Hour))
	snapshot, err := db.GetLatestSnapshot("prod")
	if err != nil || snapshot == nil {
		t.Fatalf("persisted snapshot: %v %v", snapshot, err)
	}
	warRoom := renderWarRoomPageWithAI(scan, "prod", []string{"prod", "other"}, nil, db, false)

	for name, got := range map[string]int{
		"sidebar badge":      sidebar,
		"fleet overview":     fleetRow.Critical,
		"cluster overview":   overview.CriticalCount,
		"persisted snapshot": snapshot.CriticalCount,
	} {
		if got != live {
			t.Errorf("%s = %d live critical findings, want %d", name, got, live)
		}
	}
	if !strings.Contains(warRoom, fmt.Sprintf(`<div class="summary-num">%d</div><div class="summary-label"`, live)) || !strings.Contains(warRoom, "Live Critical Findings") {
		t.Errorf("War Room banner does not show %d live critical findings", live)
	}
	if !strings.Contains(warRoom, "1 more critical node incident remain open pending resolution") {
		t.Error("War Room must say the retained node incident is open but not live")
	}

	// Legitimate difference: open incident records are per workload and
	// include retained ones — api (2 pods) counts once, plus worker, the live
	// node, and the two retained records.
	if open := activeCritical(t, db, "prod"); open != 5 {
		t.Errorf("open critical incidents = %d, want 5 (api, worker, node-live, retained node, retained billing)", open)
	}
	srv := newServer([]string{"prod", "other"}, db, 0, true)
	srv.states["prod"] = state
	rec := httptest.NewRecorder()
	srv.handleIncidentsPage(rec, httptest.NewRequest(http.MethodGet, "/incidents?cluster=prod", nil))
	page := rec.Body.String()
	if !strings.Contains(page, `<strong class="bad">5</strong>Critical open`) ||
		!strings.Contains(page, `<strong class="bad">4</strong> live critical findings now`) {
		t.Errorf("registry labels do not distinguish open incidents (5) from live findings (4): %s", page[:min(len(page), 200)])
	}
	if strings.Contains(page, "active critical") || strings.Contains(page, "critical active") {
		t.Error("registry still uses the ambiguous \"active critical\" wording")
	}
}

func TestSidebarBadgeNamesItselfLiveFindings(t *testing.T) {
	scan := scanWith(time.Now(), []analyzer.StalePod{crashPod("api-7d9f8c6b5-aaaaa", "CrashLoopBackOff")})
	body := renderWarRoomPage(scan, "prod", []string{"prod", "other"})
	if !strings.Contains(body, `title="1 live critical finding"`) {
		t.Error("sidebar badge must name what it counts")
	}
}

// One workload alternating between probe failure and crash loop is one
// finding at a time but, while each classification lingers through the
// resolution delay, two open incident records. Neither classification may
// create duplicates on repeated transitions, and the live count stays one.
func TestRepeatedProbeAndCrashLoopTransitionsForOneWorkload(t *testing.T) {
	db := countsDB(t)
	state := &dashboardState{ctx: "prod", db: db}
	pod := "checkout-5d8f7c9b6-xk2lp"
	for i := 0; i < 6; i++ {
		status := store.IssueCrashLoop
		if i%2 == 0 {
			status = store.IssueProbeFailure
		}
		now := time.Now()
		scan := scanWith(now, []analyzer.StalePod{crashPod(pod, status)})
		state.lastPersistedAt = time.Time{} // let every pass persist
		persistAnalysis(state, scan, now, alwaysTrusted)

		if live := countCriticalIssues(scan); live != 1 {
			t.Fatalf("transition %d: live critical findings = %d, want exactly 1", i, live)
		}
	}

	items, err := queryAllIncidentSummaries(db, store.IncidentFilter{Cluster: "prod", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	perType := map[string]int{}
	for _, item := range items {
		perType[item.IssueType]++
	}
	if len(items) != 2 || perType[store.IssueCrashLoop] != 1 || perType[store.IssueProbeFailure] != 1 {
		t.Fatalf("open incidents = %v, want exactly one per classification (no duplicates from flapping)", perType)
	}
	for _, item := range items {
		want := store.WorkloadFingerprintForPod("shop", pod, item.IssueType)
		if item.Fingerprint != want {
			t.Errorf("fingerprint %q changed; want %q", item.Fingerprint, want)
		}
	}
}

// An open incident whose finding disappeared is retained through the
// resolution delay rather than resolved or hidden, and stays out of the live
// count.
func TestRetainedIncidentIsNotLiveAndIsNotResolvedImmediately(t *testing.T) {
	db := countsDB(t)
	state := &dashboardState{ctx: "prod", db: db}
	pod := "checkout-5d8f7c9b6-xk2lp"

	with := scanWith(time.Now(), []analyzer.StalePod{crashPod(pod, "CrashLoopBackOff")})
	persistAnalysis(state, with, time.Now(), alwaysTrusted)
	without := scanWith(time.Now(), nil)
	state.lastPersistedAt = time.Time{}
	persistAnalysis(state, without, time.Now(), alwaysTrusted)

	if live := countCriticalIssues(without); live != 0 {
		t.Fatalf("live critical = %d after the finding disappeared", live)
	}
	if open := activeCritical(t, db, "prod"); open != 1 {
		t.Fatalf("open critical incidents = %d, want the record retained through the resolution delay", open)
	}
}
