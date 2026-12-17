package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

var criticalBadge = regexp.MustCompile(`nav-badge-critical"[^>]*>(\d+)<`)

func badgeCount(body string) string {
	if m := criticalBadge.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return "none"
}

func criticalScan(audit *analyzer.WasteAudit) *clusterScan {
	return &clusterScan{wasteAudit: audit, nodeHealth: []models.NodeConditionFinding{
		{NodeName: "node-a", ConditionType: "Ready"}, {NodeName: "node-b", ConditionType: "Ready"},
	}}
}

func TestResourceEfficiencyPreservesWarRoomBadge(t *testing.T) {
	srv, h := reviewServer(t, "one")
	scan := criticalScan(&analyzer.WasteAudit{OrphanedPVCs: []analyzer.OrphanedPVC{boundPVC("app", "data", 3)}})
	state := srv.getState("one")
	state.scan, state.observation.CompletedAt = scan, time.Now()
	want := fmt.Sprint(countCriticalIssues(scan))
	if want == "0" {
		t.Fatal("fixture must have live critical findings")
	}
	security := reviewRequest(h, http.MethodGet, "/security?cluster=one", nil).Body.String()
	waste := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String()
	if badgeCount(security) != want || badgeCount(waste) != want {
		t.Fatalf("War Room badge: security=%s resource-efficiency=%s want %s", badgeCount(security), badgeCount(waste), want)
	}

	// A stale cluster must not present retained findings as live critical ones.
	state.observation.CompletedAt = time.Now().Add(-2 * staleAfter)
	stale := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil)
	if got := badgeCount(stale.Body.String()); got != "none" {
		t.Fatalf("stale cluster shows live critical badge %s", got)
	}
	if stale.Header().Get("X-OpsCart-Data-Status") != "stale" {
		t.Fatal("stale response header missing")
	}
}

func TestResourceEfficiencyStalePageHasOneFreshnessNotice(t *testing.T) {
	srv, h := reviewServer(t, "one")
	state := srv.getState("one")
	state.scan = &clusterScan{wasteAudit: pvcAudit(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), boundPVC("app", "data", 3))}
	state.observation.CompletedAt = time.Now().Add(-2 * staleAfter)
	body := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String()
	if n := strings.Count(body, `role="alert"`); n != 1 || !strings.Contains(body, "Stale data.") {
		t.Fatalf("stale page must show exactly one freshness notice, got %d", n)
	}
	for _, want := range []string{"Last known evidence", "2026-01-02 03:04:05 UTC"} {
		if !strings.Contains(body, want) {
			t.Errorf("stale page missing %q", want)
		}
	}
	if strings.Contains(body, "Observed current state") {
		t.Error("retained evidence described as current state")
	}
}

func TestResourceEfficiencyInitialPaginationVisibility(t *testing.T) {
	audit := &analyzer.WasteAudit{}
	for i := 0; i < 26; i++ {
		audit.OldReplicaSets = append(audit.OldReplicaSets, analyzer.OldReplicaSet{Name: fmt.Sprintf("history-%02d", i), Namespace: "app"})
	}
	body := renderWasteForTest(t, audit)
	rows := reviewRowTag.FindAllString(body, -1)
	if len(rows) != 26 {
		t.Fatalf("rows=%d", len(rows))
	}
	for i, tag := range rows {
		hidden := strings.Contains(tag, " hidden")
		if (i < 25 && hidden) || (i == 25 && !hidden) {
			t.Fatalf("row %d hidden=%v; the first page must show exactly 25 rows", i+1, hidden)
		}
	}
	if strings.Count(body, `class="detail-row"`) != 26 || strings.Count(body, `class="detail-row" id=`) != strings.Count(body, "detail-row\" id=") {
		t.Fatal("inspection rows missing")
	}
	for _, tag := range regexp.MustCompile(`<tr class="detail-row"[^>]*>`).FindAllString(body, -1) {
		if !strings.Contains(tag, "hidden") {
			t.Fatal("inspection panels must start collapsed")
		}
	}
}

func TestResourceEfficiencySingularAndPluralLabels(t *testing.T) {
	audit := &analyzer.WasteAudit{
		OrphanedPVCs: []analyzer.OrphanedPVC{{Name: "pending", Namespace: "app", Status: analyzer.PVCNeverBound}},
		StaleJobs: []analyzer.StaleJob{
			{Name: "cron", Namespace: "app", IsCronJob: true, JobStatus: "NeverScheduled"},
			{Name: "cron", Namespace: "app", IsCronJob: true, JobStatus: "NoHistoryLimit"},
		},
	}
	body := renderWasteForTest(t, audit)
	for _, bad := range []string{"1 unknown requests", "+1 findings"} {
		if strings.Contains(body, bad) {
			t.Errorf("incorrect plural %q", bad)
		}
	}
	for _, want := range []string{"1 unknown request", "+1 finding"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestResourceEfficiencyPresentationContracts(t *testing.T) {
	audit := &analyzer.WasteAudit{
		OrphanedPVCs: []analyzer.OrphanedPVC{boundPVC("app", "data", 3)},
		ZeroReplicaWorkloads: []analyzer.ZeroReplicaWorkload{
			{Name: "web", Namespace: "app", Kind: "Deployment", AgeDays: 9}},
	}
	body := renderWasteForTest(t, audit)
	for _, want := range []string{
		`class="type-badge" data-kind="PersistentVolumeClaim">PVC<`, // colour follows the kind
		`class="type-badge" data-kind="Deployment">Deployment<`,
		`class="finding-pill" data-category="Storage">`, `class="bar-axis" aria-hidden="true"`,
		`<span class="bar" style="width:100%"></span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, `data-tab="Other"`) {
		t.Error("Other tab shown although no resource is in that category")
	}
	if strings.Contains(body, `M19 6l-1 14H6L5 6`) || !strings.Contains(body, `M10 16V8M14 16v-5M18 16V5`) {
		t.Error("Resource Efficiency navigation should use the bar-chart icon, not the trash icon")
	}

	audit.OrphanedServices = []analyzer.OrphanedService{{Name: "legacy", Namespace: "app", Type: "ClusterIP"}}
	if body := renderWasteForTest(t, audit); !strings.Contains(body, `data-tab="Other">Other <span>1</span>`) {
		t.Error("Other tab missing although a resource is in that category")
	}
}
