package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// namespacesOpsTestScan builds a clusterScan with authoritative evidence
// for two namespaces: "payments" (critical — crash loop + OOM zombie pods,
// unprotected) and "checkout" (degraded, protected). Mirrors the exact
// per-namespace operational signal buildNamespaceOpsRows composes from —
// scan.namespaces (the base/authoritative list), scan.namespacePodCounts,
// scan.report.NamespaceCosts (ignored),
// scan.wasteAudit.StalePods, scan.netAudit.Protected/UnprotectedNamespaces,
// and scan.AllWorkloads.
func namespacesOpsTestScan() *clusterScan {
	return &clusterScan{
		namespaceCount: 2,
		namespaces: []*corev1.Namespace{
			testNamespace("payments"),
			testNamespace("checkout"),
		},
		report: &models.CloudCostReport{
			ClusterName: "minikube",
			NamespaceCosts: []models.NamespaceCostInfo{
				{Name: "payments", PodCount: 27, EstimatedCost: models.CostRange{Best: 240}},
				{Name: "checkout", PodCount: 18, EstimatedCost: models.CostRange{Best: 90}},
			},
		},
		wasteAudit: &analyzer.WasteAudit{
			StalePods: []analyzer.StalePod{
				{Name: "api-1", Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "high", RestartCount: 12},
				{Name: "api-2", Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "OOMKilled", Severity: "critical", RestartCount: 6},
				{Name: "worker-1", Namespace: "checkout", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "high", RestartCount: 1},
			},
		},
		netAudit: &analyzer.NetworkPolicyAudit{
			ProtectedNamespaces: []analyzer.NamespaceNetworkStatus{
				{Name: "checkout", PodCount: 18, PolicyCount: 2},
			},
			UnprotectedNamespaces: []analyzer.NamespaceNetworkStatus{
				{Name: "payments", PodCount: 27, PolicyCount: 0, RiskLevel: "HIGH"},
			},
		},
		AllWorkloads: []models.WorkloadRef{
			{Name: "api", Kind: "Deployment", Namespace: "payments"},
			{Name: "billing", Kind: "Deployment", Namespace: "payments"},
			{Name: "worker", Kind: "Deployment", Namespace: "checkout"},
		},
		nodePodCounts:      map[string]int{"node-a": 27, "node-b": 18},
		namespacePodCounts: map[string]int{"payments": 27, "checkout": 18},
	}
}

func TestNamespacesPageFindingsAndNavigation(t *testing.T) {
	scan := namespacesOpsTestScan()
	scan.PodWorkloads = map[string]models.WorkloadRef{
		"payments/api-1":   scan.AllWorkloads[0],
		"payments/foreign": scan.AllWorkloads[2],
	}
	body := renderNamespacesPage(scan, "east lab", []string{"east lab", "west"})
	for _, want := range []string{
		`data-namespace="payments" data-health="Critical" data-policy="Unprotected"`,
		`data-restarts="18" data-count="3"`, "1 OOM",
		`data-namespace="checkout" data-health="Degraded" data-policy="Protected"`,
		`data-restarts="1" data-count="1"`,
		"Workload findings (2)", "View all 2 workloads", "View all 1 workloads",
		"Deployment / api", "api<small>api-1</small>", "View security evidence",
		"/investigate?pod=api-1&amp;ns=payments&amp;type=crash_loop&amp;cluster=east&#43;lab",
		"/investigate?ns=payments&amp;type=unprotected_namespace&amp;cluster=east&#43;lab",
		"/incidents?cluster=east&#43;lab&amp;ns=payments",
		"/warroom?cluster=east&#43;lab&amp;q=payments",
		"kubectl get pods -n payments -o wide --context=&#39;east lab&#39;",
		"No NetworkPolicy 1", "Needs attention 2", "Find a namespace",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"foreign", "$/mo", "$240", "$90", "Most Active Issues", "ZgotmplZ"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected %q", bad)
		}
	}
	assertNamespacePodCount(t, body, "payments", 27)
	assertNamespacePodCount(t, body, "checkout", 18)
}

func TestNamespacesPagePolicyEvidence(t *testing.T) {
	scan := namespacesOpsTestScan()
	scan.netAudit.UnprotectedNamespaces[0].PolicyCount = 1
	scan.netAudit.UnprotectedNamespaces[0].CoverageGapPodCount = 5
	scan.wasteAudit.StalePods = nil
	body := renderNamespacesPage(scan, "east", nil)
	for _, want := range []string{`data-policy="Partial"`, "No NetworkPolicy 0", "5 of 27",
		"tab=namespaces", "Workload findings (0)"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	scan.netAudit = nil
	body = renderNamespacesPage(scan, "east", nil)
	if !strings.Contains(body, "Coverage unknown") || strings.Contains(body, "View security evidence") {
		t.Error("missing policy evidence must remain unknown")
	}
}

func TestNamespacesPagePodCountsComeFromSnapshotPods(t *testing.T) {
	resources := clusterstate.ClusterResources{
		Namespaces: []*corev1.Namespace{
			testNamespace("default"),
			testNamespace("payments"),
			testNamespace("kube-system"),
		},
	}
	for i := 0; i < 4; i++ {
		resources.Pods = append(resources.Pods, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("payments-%d", i), Namespace: "payments"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		})
	}
	for i := 0; i < 7; i++ {
		resources.Pods = append(resources.Pods, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("system-%d", i), Namespace: "kube-system"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		})
	}

	state := &dashboardState{costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}
	clusterState := clusterstate.NewClusterState("cluster-a")
	clusterState.Update(resources)
	clusterState.SetAcquisitionState(clusterstate.AcquisitionHealthy)
	scan := buildClusterScan(state, clusterState.Publish())

	if len(scan.report.NamespaceCosts) != 0 {
		t.Fatalf("test fixture invalid: NamespaceCosts = %d, want 0", len(scan.report.NamespaceCosts))
	}
	assertNamespacePodCount(t, renderNamespacesPage(scan, "cluster-a", []string{"cluster-a"}), "payments", 4)
	assertNamespacePodCount(t, renderNamespacesPage(scan, "cluster-a", []string{"cluster-a"}), "kube-system", 7)
	assertNamespacePodCount(t, renderNamespacesPage(scan, "cluster-a", []string{"cluster-a"}), "default", 0)

	// Cost allocation may enrich the cost cell, but it cannot create or
	// overwrite the Pod count sourced from ClusterResources.Pods.
	scan.report.NamespaceCosts = []models.NamespaceCostInfo{
		{Name: "payments", PodCount: 400, EstimatedCost: models.CostRange{Best: 40}},
		{Name: "kube-system", PodCount: 700, EstimatedCost: models.CostRange{Best: 70}},
		{Name: "default", PodCount: 100, EstimatedCost: models.CostRange{Best: 10}},
		{Name: "cost-only", PodCount: 999, EstimatedCost: models.CostRange{Best: 99}},
	}
	body := renderNamespacesPage(scan, "cluster-a", []string{"cluster-a"})
	assertNamespacePodCount(t, body, "payments", 4)
	assertNamespacePodCount(t, body, "kube-system", 7)
	assertNamespacePodCount(t, body, "default", 0)
	if strings.Contains(body, "cost-only") {
		t.Fatalf("cost-only namespace must not create a namespace row:\n%s", body)
	}
}

func assertNamespacePodCount(t *testing.T, body, namespace string, want int) {
	t.Helper()
	marker := fmt.Sprintf(`data-namespace="%s"`, namespace)
	markerIndex := strings.Index(body, marker)
	if markerIndex == -1 {
		t.Fatalf("namespace row %q not found", namespace)
	}
	row, _, ok := strings.Cut(body[markerIndex:], "</tbody>")
	if !ok || !strings.Contains(row, fmt.Sprintf(`<td class="ns-pods">%d</td>`, want)) {
		t.Errorf("namespace %q expected %d pods", namespace, want)
	}
}

func TestNamespacesPageAttentionCardsOmittedWhenNoEvidence(t *testing.T) {
	scan := &clusterScan{
		namespaceCount: 1,
		namespaces:     []*corev1.Namespace{testNamespace("quiet-ns")},
		report: &models.CloudCostReport{
			ClusterName: "minikube",
			NamespaceCosts: []models.NamespaceCostInfo{
				{Name: "quiet-ns", PodCount: 3, EstimatedCost: models.CostRange{Best: 10}},
			},
		},
	}
	body := renderNamespacesPage(scan, "minikube", []string{"minikube"})
	if strings.Contains(body, "Namespaces Needing Attention") {
		t.Fatalf("attention section must not render when no namespace has qualifying evidence:\n%s", body)
	}
	if !strings.Contains(body, `class="ns-health">Healthy</span>`) {
		t.Fatalf("namespace with zero active issues must render Healthy:\n%s", body)
	}
}

func TestNamespacesPageEmptyScanRendersWithoutPanic(t *testing.T) {
	body := renderNamespacesPage(nil, "minikube", []string{"minikube"})
	if !strings.Contains(body, "No namespace data available") {
		t.Fatalf("expected empty-state message for nil scan:\n%s", body)
	}
}

// ── Regression coverage: authoritative namespace inventory drives rows,
// not NamespaceCosts (see the reported bug: KPI said 12 namespaces, the
// table said "No namespace data available") ──────────────────────────────

func TestNamespacesPageTwelveNamespacesZeroCostsProduceTwelveRows(t *testing.T) {
	var namespaces []*corev1.Namespace
	for i := 1; i <= 12; i++ {
		namespaces = append(namespaces, testNamespace(fmt.Sprintf("ns-%02d", i)))
	}
	scan := &clusterScan{
		namespaceCount: 12,
		namespaces:     namespaces,
		report:         &models.CloudCostReport{ClusterName: "minikube"}, // zero NamespaceCosts entries
	}

	body := renderNamespacesPage(scan, "minikube", []string{"minikube"})

	if !strings.Contains(body, `<strong>12</strong>Namespaces`) {
		t.Fatalf("Total Namespaces KPI must read 12:\n%s", body)
	}
	if strings.Contains(body, "No namespace data available") {
		t.Fatalf("empty state must not render when the authoritative inventory has 12 namespaces:\n%s", body)
	}
	for _, ns := range namespaces {
		want := fmt.Sprintf(`<span class="ns-name">%s</span>`, ns.Name)
		if !strings.Contains(body, want) {
			t.Fatalf("missing row for namespace %q:\n%s", ns.Name, body)
		}
	}
	if strings.Contains(body, "not listed individually") {
		t.Fatalf("the old row-completeness caveat must no longer exist:\n%s", body)
	}
}

func TestNamespacesPageNamespaceWithoutCostDataStillRenders(t *testing.T) {
	scan := &clusterScan{
		namespaceCount: 2,
		namespaces:     []*corev1.Namespace{testNamespace("has-cost"), testNamespace("no-cost")},
		report: &models.CloudCostReport{
			ClusterName: "minikube",
			NamespaceCosts: []models.NamespaceCostInfo{
				{Name: "has-cost", PodCount: 5, EstimatedCost: models.CostRange{Best: 50}},
			},
		},
	}
	body := renderNamespacesPage(scan, "minikube", []string{"minikube"})

	if !strings.Contains(body, `<span class="ns-name">no-cost</span>`) {
		t.Fatalf("namespace without any NamespaceCosts entry must still render a row:\n%s", body)
	}
	if !strings.Contains(body, `<span class="ns-name">has-cost</span>`) {
		t.Fatalf("namespace with cost data must still render:\n%s", body)
	}

	if !strings.Contains(body, `<td class="ns-pods">—</td>`) {
		t.Error("absent pod inventory should show unknown")
	}
}

func TestNamespacesPageNamespaceCostsDoNotCreateRows(t *testing.T) {
	scan := &clusterScan{
		namespaceCount: 1,
		namespaces:     []*corev1.Namespace{testNamespace("real-ns")},
		report: &models.CloudCostReport{
			ClusterName: "minikube",
			NamespaceCosts: []models.NamespaceCostInfo{
				{Name: "real-ns", PodCount: 4, EstimatedCost: models.CostRange{Best: 40}},
				// ghost-ns: stale/bogus cost-allocation data for a namespace
				// that is no longer (or never was) in the authoritative
				// Kubernetes namespace inventory.
				{Name: "ghost-ns", PodCount: 99, EstimatedCost: models.CostRange{Best: 999}},
			},
		},
	}
	body := renderNamespacesPage(scan, "minikube", []string{"minikube"})

	if strings.Contains(body, "ghost-ns") {
		t.Fatalf("a namespace present only in NamespaceCosts must never appear as a row:\n%s", body)
	}
	if !strings.Contains(body, `<span class="ns-name">real-ns</span>`) {
		t.Fatalf("real-ns must render:\n%s", body)
	}
	if strings.Contains(body, "$40") {
		t.Fatalf("cost should not appear on the namespace page:\n%s", body)
	}
	if !strings.Contains(body, `<strong>1</strong>Namespaces`) {
		t.Fatalf("Total Namespaces KPI must reflect only the authoritative inventory (1), not NamespaceCosts (2):\n%s", body)
	}
}

func TestNamespacesPageRowOrderIsDeterministic(t *testing.T) {
	build := func() *clusterScan {
		return &clusterScan{
			namespaceCount: 3,
			namespaces: []*corev1.Namespace{
				testNamespace("zeta-ns"), testNamespace("alpha-ns"), testNamespace("mid-ns"),
			},
			report: &models.CloudCostReport{ClusterName: "minikube"},
		}
	}

	first := renderNamespacesPage(build(), "minikube", []string{"minikube"})
	second := renderNamespacesPage(build(), "minikube", []string{"minikube"})
	if first != second {
		t.Fatal("row order must be deterministic across renders of identical input")
	}

	// All three are equally Healthy with zero active issues, so the
	// health-rank/issue-count sort falls through to the alphabetical
	// name tiebreak.
	ai := strings.Index(first, `<span class="ns-name">alpha-ns</span>`)
	mi := strings.Index(first, `<span class="ns-name">mid-ns</span>`)
	zi := strings.Index(first, `<span class="ns-name">zeta-ns</span>`)
	if ai == -1 || mi == -1 || zi == -1 {
		t.Fatalf("expected all three namespace rows present: alpha=%d mid=%d zeta=%d\n%s", ai, mi, zi, first)
	}
	if !(ai < mi && mi < zi) {
		t.Fatalf("expected alphabetical order for equal-health namespaces: alpha=%d mid=%d zeta=%d\n%s", ai, mi, zi, first)
	}
}

func TestNamespacesPageEmptyStateReflectsAuthoritativeInventoryOnly(t *testing.T) {
	// Namespaces empty, but NamespaceCosts is not — stale/bogus cost data
	// alone must never fake a non-empty namespace list.
	scan := &clusterScan{
		namespaceCount: 0,
		namespaces:     nil,
		report: &models.CloudCostReport{
			ClusterName: "minikube",
			NamespaceCosts: []models.NamespaceCostInfo{
				{Name: "ghost", PodCount: 1, EstimatedCost: models.CostRange{Best: 5}},
			},
		},
	}
	body := renderNamespacesPage(scan, "minikube", []string{"minikube"})
	if !strings.Contains(body, "No namespace data available") {
		t.Fatalf("empty state must render when the authoritative namespace inventory is empty, even if NamespaceCosts is not:\n%s", body)
	}
	if strings.Contains(body, "ghost") {
		t.Fatalf("a stale NamespaceCosts entry must not leak into the page when the inventory is empty:\n%s", body)
	}

	// Inventory non-empty, NamespaceCosts empty — this was the reported
	// bug and must no longer produce the empty state.
	scan2 := &clusterScan{
		namespaceCount: 1,
		namespaces:     []*corev1.Namespace{testNamespace("real-ns")},
		report:         &models.CloudCostReport{ClusterName: "minikube"},
	}
	body2 := renderNamespacesPage(scan2, "minikube", []string{"minikube"})
	if strings.Contains(body2, "No namespace data available") {
		t.Fatalf("empty state must not render merely because NamespaceCosts is empty:\n%s", body2)
	}
}

func TestNamespaceInstanceAndIdleEvidence(t *testing.T) {
	scan := namespacesOpsTestScan()
	scan.netAudit = nil
	scan.PodWorkloads = map[string]models.WorkloadRef{
		"payments/api-1": {Name: "api", Kind: "StatefulSet", Namespace: "payments"},
	}
	scan.wasteAudit.AbandonedNamespaces = []analyzer.AbandonedNamespace{
		{Name: "checkout", Reason: "Idle <test>"},
	}
	body := renderNamespacesPage(scan, "east", nil)
	for _, want := range []string{
		">api-1</a>", "Idle &lt;test&gt;", "type=idle_namespace",
		"Coverage unknown", "type=oomkilled",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected %q", want)
		}
	}
}
