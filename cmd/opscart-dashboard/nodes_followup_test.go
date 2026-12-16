package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
)

func TestNetworkUnavailableIsNotResourcePressure(t *testing.T) {
	net := fxNode("n", fxCondition(corev1.NodeNetworkUnavailable, corev1.ConditionTrue, "NoRoutes",
		"route missing"))
	row := rowFor(t, net)
	if row.UnderPressure() || !row.NetworkDown || row.Status != nodeStatusReady {
		t.Fatalf("network fault miscounted: pressure=%v net=%v status=%s", row.Pressure,
			row.NetworkDown, row.Status)
	}
	both := rowFor(t, fxNode("n", fxCondition(corev1.NodeNetworkUnavailable, corev1.ConditionTrue, "", ""),
		fxCondition(corev1.NodePIDPressure, corev1.ConditionTrue, "", "")))
	if len(both.Pressure) != 1 || both.Pressure[0] != "PIDPressure" || !both.NetworkDown {
		t.Fatalf("pressure=%v net=%v", both.Pressure, both.NetworkDown)
	}
	unknown := rowFor(t, fxNode("n", fxCondition(corev1.NodeNetworkUnavailable,
		corev1.ConditionUnknown, "", "")))
	if unknown.NetworkDown || unknown.UnderPressure() {
		t.Fatal("unknown network state is neither a fault nor pressure")
	}
}

func TestNetworkUnavailableStaysVisibleAndFilterableButNotCounted(t *testing.T) {
	scan := fxScan([]*corev1.Node{
		fxNode("net-node", fxCondition(corev1.NodeNetworkUnavailable, corev1.ConditionTrue, "NoRoutes", "")),
		fxNode("ok-node"),
	}, nil, nil)
	srv := fxServer(map[string]*clusterScan{"alpha": scan}, "alpha")
	_, body := fxGet(t, srv, "/infrastructure")
	if !strings.Contains(body, "<strong>0</strong>Under pressure") {
		t.Fatal("network fault counted as pressure")
	}
	if !strings.Contains(body, "Network unavailable") {
		t.Fatal("network condition must stay visible")
	}
	_, filtered := fxGet(t, srv, "/infrastructure?cond=network")
	if len(nodeGroups(filtered)) != 1 || !strings.Contains(filtered, `data-node="net-node"`) {
		t.Fatal("network filter must select the node")
	}
	_, pressure := fxGet(t, srv, "/infrastructure?cond=pressure")
	if len(nodeGroups(pressure)) != 0 {
		t.Fatal("pressure filter must not include a network-only node")
	}
}

func TestPoolOperationalMetadataFromNodeLabels(t *testing.T) {
	labeled := func(sku, prio, mode string) fxNodeOpt {
		return func(n *corev1.Node) {
			n.Labels["node.kubernetes.io/instance-type"] = sku
			if prio != "" {
				n.Labels["kubernetes.azure.com/scalesetpriority"] = prio
			}
			if mode != "" {
				n.Labels["kubernetes.azure.com/mode"] = mode
			}
		}
	}
	scan := fxScan([]*corev1.Node{
		fxNode("a1", labeled("size.large", "spot", "user")), fxNode("a2", labeled("size.large",
			"spot", "user")),
		fxNode("s1", labeled("size.small", "regular", "system")),
		fxNode("b1", labeled("size.small", "", ""),
			func(n *corev1.Node) { n.Labels["node.kubernetes.io/instance-type"] = "" }),
		fxNode("m1", labeled("size.large", "spot", "user")), fxNode("m2", labeled("size.small",
			"regular", "user")),
	}, []models.NodeInfo{fxInfo("a1", "spotpool", "", 1, 4, 1, 8), fxInfo("a2", "spotpool", "", 1, 4, 1, 8),
		fxInfo("s1", "syspool", "", 1, 4, 1, 8), fxInfo("b1", "barepool", "", 1, 4, 1, 8),
		fxInfo("m1", "mixed", "", 1, 4, 1, 8), fxInfo("m2", "mixed", "", 1, 4, 1, 8)}, nil)
	rows := map[string]poolRow{}
	for _, p := range buildPoolRows(buildNodeRows("c", scan, fixtureNow), nodesQuery{}) {
		rows[p.Name] = p
	}
	want := map[string][4]string{
		"spotpool": {"size.large", "Spot", "User", "Not reported"},
		"syspool":  {"size.small", "Regular", "System", "Not reported"},
		"barepool": {"Not reported", "Not reported", "Not reported", "Not reported"},
		"mixed":    {"Mixed (size.large, size.small)", "Mixed (Regular, Spot)", "User", "Not reported"},
	}
	for name, w := range want {
		p := rows[name]
		if got := [4]string{p.VMSize, p.Capacity, p.Mode, p.Autoscaling}; got != w {
			t.Errorf("%s: got %v want %v", name, got, w)
		}
	}
	srv := fxServer(map[string]*clusterScan{"alpha": scan}, "alpha")
	_, body := fxGet(t, srv, "/infrastructure?tab=pools")
	for _, s := range []string{"VM SKU", "size.large", "Spot · User pool", "Regular · System pool", "Autoscaling: Not reported"} {
		if !strings.Contains(body, s) {
			t.Errorf("pools tab missing %q", s)
		}
	}
	if strings.Contains(body, "$") || strings.Contains(strings.ToLower(body), "saving") {
		t.Fatal("restored metadata must not bring back pricing")
	}
}

func TestPoolAutoscalingUsesOnlyAuthoritativeMaximum(t *testing.T) {
	scan := fxScan([]*corev1.Node{fxNode("a1"), fxNode("b1")},
		[]models.NodeInfo{fxInfo("a1", "scaled", "", 1, 4, 1, 8), fxInfo("b1", "fixed", "", 1, 4, 1, 8)}, nil)
	scan.report.NodePoolCosts = []models.NodePoolCost{{Name: "scaled", NodeCount: 1,
		MaxNodeCount: 5}, {Name: "fixed", NodeCount: 1}}
	got := map[string]string{}
	for _, p := range buildPoolRows(buildNodeRows("c", scan, fixtureNow), nodesQuery{}) {
		got[p.Name] = p.Autoscaling
	}
	if got["scaled"] != "Max 5 (min not reported)" || got["fixed"] != "Not reported" {
		t.Fatalf("bounds inferred or lost: %v", got)
	}
}

func TestPoolResourceShareIsUnknownWithPartialEvidence(t *testing.T) {
	scan := fxScan([]*corev1.Node{fxNode("a"), fxNode("b"), fxNode("c"), fxNode("d")}, []models.NodeInfo{
		fxInfo("a", "p", "", 1, 4, 2, 8), fxInfo("b", "p", "", 3, 0, 2, 8),
		fxInfo("c", "q", "", 1, 4, 2, 8), fxInfo("d", "q", "", 3, 4, 2, 8)}, nil)
	pools := map[string]poolRow{}
	for _, p := range buildPoolRows(buildNodeRows("c", scan, fixtureNow), nodesQuery{}) {
		pools[p.Name] = p
	}
	if p := pools["p"]; p.CPU.Known() || p.CPU.PctText() != "Unknown" || !p.Mem.Known() || p.Mem.PctText() != "25%" {
		t.Fatalf("cpu must be unknown while memory stays known: cpu=%+v mem=%+v", p.CPU, p.Mem)
	}
	if q := pools["q"]; !q.CPU.Known() || q.CPU.Requested != 4 || q.CPU.Allocatable != 8 {
		t.Fatalf("complete evidence must aggregate: %+v", q.CPU)
	}
}

func TestNodeLabelsAreCollapsedByDefault(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure?open=alpha-n02")
	chunk := nodeGroups(body)[1][0]
	i := strings.Index(chunk, "<dt>Labels</dt>")
	if i < 0 || !strings.Contains(chunk[i:i+400], `<details class="nd-more"><summary>Show 3 labels`) {
		t.Fatalf("labels must sit behind an expandable control: %.400s", chunk[i:])
	}
	if strings.Contains(chunk[i:i+200], `<ul class="nd-list"><li>`) && !strings.Contains(chunk[i:i+400], "<details") {
		t.Fatal("labels rendered open")
	}
}

func TestNodesPageWithScanInFlightAndNoPublishedScanIsUnavailable(t *testing.T) {
	srv := fxServer(nil, "alpha")
	state := &dashboardState{ctx: "alpha"}
	state.scanning.Store(true)
	srv.states["alpha"] = state
	code, body := fxGet(t, srv, "/infrastructure")
	if code != 503 || !strings.Contains(body, "alpha") {
		t.Fatalf("status %d: expected the unavailable response, not a panic", code)
	}
	if strings.Contains(body, "nd-tiles") {
		t.Fatal("no totals may be rendered without a scan")
	}
}

func TestNodePodFragmentsCarryStaleNoticeOnEveryLoad(t *testing.T) {
	srv := fleetServer()
	old := time.Now().Add(-time.Hour)
	srv.states["alpha"].observation.CompletedAt = old
	base := "/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1"
	for name, target := range map[string]string{
		"initial": base, "search": base + "&q=agent", "pagination": base + "&page=2",
		"clear search": "/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1",
	} {
		w := fxRecord(srv, target)
		body := w.Body.String()
		if w.Header().Get("X-OpsCart-Data-Status") != "stale" || strings.Count(body, `data-availability="Stale"`) != 1 {
			t.Errorf("%s: header=%q notices=%d", name, w.Header().Get("X-OpsCart-Data-Status"),
				strings.Count(body, `data-availability="Stale"`))
		}
		if !strings.Contains(body, old.UTC().Format("2006-01-02 15:04:05")) {
			t.Errorf("%s: last successful scan time missing", name)
		}
	}
	_, fresh := fxGet(t, srv, "/infrastructure/node-pods?cluster=beta&node=beta-n01&fragment=1")
	if strings.Contains(fresh, "Stale data") {
		t.Fatal("reporting cluster must not show a stale notice")
	}
	_, full := fxGet(t, srv, "/infrastructure/node-pods?cluster=alpha&node=alpha-n01")
	if strings.Count(full, "Stale data.") != 1 {
		t.Fatalf("full page must show exactly one notice, got %d", strings.Count(full, "Stale data."))
	}
}

func TestNodeIncidentsReadIsBoundedAndReportsTruncation(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var data []store.IncidentData
	for i := 0; i < 30; i++ {
		data = append(data,
			store.IncidentData{Fingerprint: fmt.Sprintf("auth/Deployment/d%02d/crash_loop", i),
				Namespace: "auth", Resource: fmt.Sprintf("noise-%02d", i), IssueType: "crash_loop",
				Severity: "high"})
	}
	data = append(data, store.IncidentData{Fingerprint: "cluster/Node/alpha-n02/DiskPressure",
		Resource:  "alpha-n02",
		IssueType: "DiskPressure", Severity: "high"})
	if err := db.UpsertIncidents("alpha", "s", data); err != nil {
		t.Fatal(err)
	}
	srv := fleetServer()
	srv.db = db
	_, body := fxGet(t, srv, "/infrastructure/node-incidents?cluster=alpha&node=alpha-n02")
	if !strings.Contains(body, "DiskPressure") || strings.Contains(body, "Only the most recent") {
		t.Fatal("within the bound the exact node incident is listed with no truncation notice")
	}
	defer func(old int) { incidentScanLimit = old }(incidentScanLimit)
	incidentScanLimit = 10
	_, body = fxGet(t, srv, "/infrastructure/node-incidents?cluster=alpha&node=alpha-n02")
	if !strings.Contains(body, "older matching incidents may not be listed") {
		t.Fatal("hitting the read bound must be disclosed")
	}
}

func TestSharedSidebarKeepsFleetDestinationForOtherPages(t *testing.T) {
	list := []string{"alpha", "beta"}
	html := buildSidebar("dashboard", "alpha", "alpha", list, 0)
	if !strings.Contains(html, `class="picker-all" href="/fleet"`) || strings.Contains(html, "scope=all") {
		t.Fatalf("other pages must keep All clusters -> /fleet")
	}
	fleet := buildSidebar("fleet", "alpha", "alpha", list, 0)
	if !strings.Contains(fleet, `href="/fleet" aria-current="true"`) {
		t.Fatal("fleet page stays current on its own entry")
	}
	if got := buildSidebar("dashboard", "alpha", "alpha", []string{"alpha"},
		0); strings.Contains(got, "picker-all") {
		t.Fatal("single-cluster installs have no picker")
	}
}

func TestNodePlacementEvidenceHasNoCausalWordingAndOrdersDeterministically(t *testing.T) {
	scan := fxAlpha()
	w := []models.CorrelatedWorkload{{Namespace: "blue", Kind: "Deployment", Name: "api", PodCount: 1},
		{Namespace: "green", Kind: "Deployment", Name: "api", PodCount: 2}}
	scan.nodeHealth = []models.NodeConditionFinding{
		{NodeName: "alpha-n03", ConditionType: "PIDPressure", CorrelatedWorkloads: w},
		{NodeName: "alpha-n03", ConditionType: "MemoryPressure", CorrelatedWorkloads: w}}
	srv := fxServer(map[string]*clusterScan{"alpha": scan}, "alpha")
	_, body := fxGet(t, srv, "/infrastructure?open=alpha-n03")
	chunk := nodeGroups(body)[2][0]
	if strings.Count(chunk, "currently placed on this node") != 1 || !strings.Contains(chunk,
		"2 workload groups · 3 pods") {
		t.Fatal("one node shows one placement summary however many findings it has")
	}
	if strings.Index(chunk, "MemoryPressure <span") > strings.Index(chunk, "PIDPressure <span") {
		t.Fatal("findings must be ordered by type regardless of input order")
	}
	lower := strings.ToLower(chunk)
	for _, bad := range []string{"caused by", "impacted by", "affected workloads", "workloads impacted"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("causal wording %q", bad)
		}
	}
}

func TestNodeAndPoolOrderIsIndependentOfInputOrder(t *testing.T) {
	nodes := []*corev1.Node{fxNode("n-b"), fxNode("n-a"), fxNode("n-c")}
	infos := []models.NodeInfo{fxInfo("n-b", "pool-b", "", 1, 4, 1, 8), fxInfo("n-a", "pool-a", "",
		1, 4, 1, 8),
		fxInfo("n-c", "", "", 1, 4, 1, 8)}
	order := func(ns []*corev1.Node) string {
		var names []string
		rows := buildNodeRows("c", fxScan(ns, infos, nil), fixtureNow)
		nodesQuery{Dir: "asc"}.sortRows(rows)
		for _, n := range rows {
			names = append(names, n.Name+"/"+n.Pool)
		}
		return strings.Join(names, ",")
	}
	rev := []*corev1.Node{nodes[2], nodes[1], nodes[0]}
	if a, b := order(nodes), order(rev); a != b || !strings.Contains(a, "n-c/default") {
		t.Fatalf("order depends on input or default pool lost: %s vs %s", a, b)
	}
}
