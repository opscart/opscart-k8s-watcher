package main

import (
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
)

func fleetServer() *server {
	return fxServer(map[string]*clusterScan{"alpha": fxAlpha(), "beta": fxBeta()}, "alpha", "beta")
}

func TestNodesAllScopeStaysOnNodesAndCombinesClusters(t *testing.T) {
	code, body := fxGet(t, fleetServer(), "/infrastructure?scope=all")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{"2 of 2 clusters reporting", `<strong>6</strong>Nodes`, `<strong>3</strong>Node pools`,
		"alpha-n01", "beta-n01", `data-label="Cluster">beta`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(body, `class="picker-all" href="/infrastructure?scope=all" aria-current="true"`) {
		t.Fatal("All clusters must stay on Nodes and be the current picker entry")
	}
	if strings.Contains(body, `href="/fleet" aria-current`) || strings.Contains(body, "Stale data") {
		t.Fatal("must not redirect to Fleet or show a single-cluster stale banner")
	}
	if strings.Contains(body, "Last successful scan 20") || strings.Contains(body, `class="nd-scan"`) {
		t.Fatal("aggregated view must not claim one global freshness time")
	}
}

func TestNodesPickerKeepsTabAndCarriesNoSelectedNodeAcrossClusters(t *testing.T) {
	srv := fleetServer()
	_, body := fxGet(t, srv, "/infrastructure?cluster=alpha&tab=pools")
	for _, want := range []string{`href="/infrastructure?cluster=beta&amp;tab=pools"`, `class="picker-all" href="/infrastructure?scope=all&amp;tab=pools"`} {
		if !strings.Contains(body, want) {
			t.Errorf("picker link missing %s", want)
		}
	}
	_, body = fxGet(t, srv, "/infrastructure?cluster=alpha&open=alpha-n02&sort=cpu&q=n0")
	if strings.Contains(body, `href="/infrastructure?cluster=beta&amp;open=`) || strings.Contains(body, "cluster=beta&amp;q=") ||
		strings.Contains(body, "cluster=beta&amp;sort=") {
		t.Fatal("switching cluster must drop the selected node and cluster-specific filters")
	}
}

func TestNodesAllScopeKeysByClusterAndNeverCrossesClusters(t *testing.T) {
	_, body := fxGet(t, fleetServer(), "/infrastructure?scope=all")
	groups := nodeGroups(body)
	seen := map[string]bool{}
	for _, g := range groups {
		cluster, node, inner := g[1], g[2], g[0]
		seen[cluster+"/"+node] = true
		other := map[string]string{"alpha": "beta", "beta": "alpha"}[cluster]
		if strings.Contains(inner, "cluster="+other+"&") || strings.Contains(inner, "cluster="+other+`"`) {
			t.Fatalf("%s/%s links to cluster %s", cluster, node, other)
		}
	}
	if !seen["alpha/shared-node"] || !seen["beta/shared-node"] {
		t.Fatalf("same node name in two clusters must stay two rows: %v", seen)
	}
	_, deep := fxGet(t, fleetServer(), "/infrastructure?scope=all&open=shared-node&open_cluster=beta")
	if strings.Count(deep, "nd-node expanded") != 1 || !strings.Contains(deep, `nd-node expanded" data-cluster="beta" data-node="shared-node"`) {
		t.Fatal("open must select the named cluster's node only")
	}
	_, pools := fxGet(t, fleetServer(), "/infrastructure?scope=all&tab=pools")
	if strings.Count(pools, `data-label="Pool"`) != 3 || !strings.Contains(pools, `href="/infrastructure?cluster=beta&amp;pool=default"`) {
		t.Fatal("pools are keyed by cluster+name and link to one cluster")
	}
}

func TestNodesAllScopeExcludesNonReportingClusters(t *testing.T) {
	srv := fleetServer()
	srv.clusterList = []string{"down", "alpha", "stale", "beta", "new"}
	srv.states["down"] = &dashboardState{ctx: "down", initFailure: acquisition.FailureCredential}
	srv.states["stale"] = &dashboardState{ctx: "stale", scan: fxBeta(),
		observation: scanObservation{CompletedAt: time.Now().Add(-time.Hour)}}
	srv.states["new"] = &dashboardState{ctx: "new"}
	code, body := fxGet(t, srv, "/infrastructure?scope=all")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{"2 of 5 clusters reporting", "3 of 5 clusters not reporting",
		"Credential unavailable",
		`class="nd-state">Stale`, `class="nd-state">Connecting`, "No successful scan", `<strong>6</strong>Nodes`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, `data-cluster="stale"`) || strings.Contains(body, `data-cluster="down"`) {
		t.Fatal("non-reporting clusters must contribute no rows")
	}
	if strings.Contains(body, "Stale data.") {
		t.Fatal("per-cluster exclusion replaces the single-cluster banner")
	}
}

func TestNodesAllScopeWithNoReportingClusterIsExplicitlyUnavailable(t *testing.T) {
	srv := &server{clusterList: []string{"a", "b"}, states: map[string]*dashboardState{
		"a": {ctx: "a", initFailure: acquisition.FailurePermission},
		"b": {ctx: "b", scan: fxBeta(),
			observation: scanObservation{CompletedAt: time.Now().Add(-time.Hour)}},
	}}
	code, body := fxGet(t, srv, "/infrastructure?scope=all")
	if code != 503 || !strings.Contains(body,
		"Node inventory unavailable") || !strings.Contains(body, "0 of 2 clusters reporting") {
		t.Fatalf("all-down must be explicit (status %d)", code)
	}
	if strings.Contains(body, "nd-tiles") || strings.Contains(body, "<table") {
		t.Fatal("unavailable state must not render totals or an empty table")
	}
	if strings.Contains(body, `<strong>0</strong>Ready`) {
		t.Fatal("all-down must never read as a healthy zero")
	}
}

func TestNodesSingleScopeUnaffectedByUnavailableFirstCluster(t *testing.T) {
	srv := fleetServer()
	srv.clusterList = []string{"down", "alpha"}
	srv.states["down"] = &dashboardState{ctx: "down", initFailure: acquisition.FailureUnreachable}
	if code, body := fxGet(t, srv,
		"/infrastructure?cluster=alpha"); code != 200 || !strings.Contains(body, "alpha-n01") {
		t.Fatalf("alpha must still render when the first configured cluster is down (%d)", code)
	}
	_, body := fxGet(t, srv, "/infrastructure?scope=all")
	if !strings.Contains(body, "1 of 2 clusters reporting") || !strings.Contains(body, "alpha-n01") {
		t.Fatal("aggregate must skip the unavailable first cluster and keep the rest")
	}
}

func TestNodesSingleClusterStaleBannerStillApplies(t *testing.T) {
	srv := fleetServer()
	srv.states["beta"].observation.CompletedAt = time.Now().Add(-time.Hour)
	_, body := fxGet(t, srv, "/infrastructure?cluster=beta")
	if !strings.Contains(body, "Stale data.") {
		t.Fatal("single-cluster Nodes keeps the shared stale notice")
	}
}
