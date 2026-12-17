package main

import (
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// mixedReviewAudit has operational findings, a resource with two findings
// and single-finding resources across categories.
func mixedReviewAudit() *analyzer.WasteAudit {
	return &analyzer.WasteAudit{
		AbandonedNamespaces: []analyzer.AbandonedNamespace{{Name: "idle-ns"}},
		StalePods: []analyzer.StalePod{
			{Name: "crash", Namespace: "app", Kind: analyzer.StalePodZombie},
			{Name: "unowned", Namespace: "app", Kind: analyzer.StalePodIdle},
		},
		OrphanedPVCs: []analyzer.OrphanedPVC{{Name: "pvc", Namespace: "app", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 1 << 30}},
		StaleJobs: []analyzer.StaleJob{
			{Name: "cron", Namespace: "app", IsCronJob: true, JobStatus: "NeverScheduled"},
			{Name: "cron", Namespace: "app", IsCronJob: true, JobStatus: "NoHistoryLimit"},
		},
		BrokenIngresses: []analyzer.BrokenIngress{{Name: "web", Namespace: "app"}},
		MisconfiguredHPAs: []analyzer.MisconfiguredHPA{
			{Name: "api", Namespace: "app", IsActive: true}, {Name: "web", Namespace: "app", Condition: "AlwaysAtMin"},
		},
		OldReplicaSets: []analyzer.OldReplicaSet{{Name: "rs", Namespace: "app"}},
	}
}

func TestOverviewUsesResourceEfficiencyCounts(t *testing.T) {
	audit := mixedReviewAudit()
	// Efficiency: idle-ns, unowned, pvc, cron(2), web HPA, rs = 6 resources / 7 findings.
	// Operational (crash Pod, web Ingress, api HPA) stays in War Room.
	m := buildReviewModel("one", "", audit, availReporting, time.Time{})
	if len(m.Resources) != 6 || m.Findings != 7 {
		t.Fatalf("model resources=%d findings=%d", len(m.Resources), m.Findings)
	}
	scan := &clusterScan{wasteAudit: audit, report: &models.CloudCostReport{}}
	overview := buildOverviewData(scan, "one", []string{"one"}, &store.NullStore{}, time.Time{})
	if overview.ReviewResources != len(m.Resources) || overview.ReviewFindings != m.Findings {
		t.Fatalf("overview resources=%d findings=%d; resource efficiency resources=%d findings=%d",
			overview.ReviewResources, overview.ReviewFindings, len(m.Resources), m.Findings)
	}
	resources, findings := reviewTotals(analyzer.BuildWastePresentation(audit))
	if resources != 6 || findings != 7 {
		t.Fatalf("reviewTotals=%d/%d", resources, findings)
	}
	// The legacy presentation counts (and /api/summary) keep operational findings.
	if c := analyzer.BuildWastePresentation(audit).Counts; c.Findings != 10 || c.Operational != 3 {
		t.Fatalf("legacy counts changed: %+v", c)
	}
}

func TestOverviewMissingAuditIsNotZero(t *testing.T) {
	overview := buildOverviewData(&clusterScan{report: &models.CloudCostReport{}}, "one", []string{"one"}, &store.NullStore{}, time.Time{})
	if overview.HasWasteAudit {
		t.Fatal("missing audit reported as available")
	}
	var buf strings.Builder
	if err := getOverviewTmpl().Execute(&buf, overview); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "— resources for review") {
		t.Fatal("missing audit must render as unknown, not zero")
	}
}
