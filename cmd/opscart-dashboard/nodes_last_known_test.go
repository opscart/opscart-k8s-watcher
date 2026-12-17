package main

import (
	"strings"
	"testing"
	"time"
)

// staleAlpha serves alpha's inventory from a scan older than staleAfter.
func staleAlpha() *server {
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha()}, "alpha")
	srv.states["alpha"].observation.CompletedAt = time.Now().Add(-time.Hour)
	return srv
}

// noLiveHealth fails when body presents a stale observation as live health.
func noLiveHealth(t *testing.T, target, body string) {
	t.Helper()
	for _, live := range []string{"tone-good", `class="good"`} {
		if strings.Contains(body, live) {
			t.Errorf("%s: stale page carries live-health styling %q", target, live)
		}
	}
}

// A stale cluster's Nodes inventory stays visible, behind the shared notice,
// with every Ready and Running value labelled last known and nothing green —
// on the main list, expanded nodes, search, pagination and pools.
func TestStaleNodesShowLastKnownValues(t *testing.T) {
	srv := staleAlpha()
	for _, target := range []string{
		"/infrastructure?cluster=alpha",
		"/infrastructure?cluster=alpha&open=alpha-n02",
		"/infrastructure?cluster=alpha&q=alpha-n0",
		"/infrastructure?cluster=alpha&page=2",
	} {
		code, body := fxGet(t, srv, target)
		if code != 200 {
			t.Fatalf("%s: status %d", target, code)
		}
		if strings.Count(body, "Stale data.") != 1 {
			t.Errorf("%s: want exactly one stale notice", target)
		}
		for _, want := range []string{"Ready (last known)", "Node conditions (last known)"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %q", target, want)
			}
		}
		noLiveHealth(t, target, body)
	}
	_, body := fxGet(t, srv, "/infrastructure?cluster=alpha&open=alpha-n02")
	if !strings.Contains(body, "Running (last known)") ||
		!strings.Contains(body, "Last known state from the last successful scan") {
		t.Error("expanded node workloads must read as last known")
	}
	_, pools := fxGet(t, srv, "/infrastructure?cluster=alpha&tab=pools")
	if !strings.Contains(pools, "ready (last known)") {
		t.Error("pool readiness must read as last known")
	}
	noLiveHealth(t, "pools", pools)
}

// The per-node pod list is fetched as a fragment without the page's <main>,
// so it carries its own notice; search and pagination keep the labels.
func TestStaleNodePodFragmentsShowLastKnownValues(t *testing.T) {
	srv := staleAlpha()
	for _, target := range []string{
		"/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1",
		"/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1&page=2",
		"/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1&q=filler",
		"/infrastructure/node-pods?cluster=alpha&node=alpha-n01",
	} {
		code, body := fxGet(t, srv, target)
		if code != 200 {
			t.Fatalf("%s: status %d", target, code)
		}
		if strings.Count(body, "Stale data.") != 1 {
			t.Errorf("%s: want exactly one stale notice", target)
		}
		if !strings.Contains(body, "(last known)") {
			t.Errorf("%s: pod values not labelled last known", target)
		}
		noLiveHealth(t, target, body)
	}
}

// A Reporting cluster keeps its live presentation: no last-known labels.
func TestReportingNodesKeepLivePresentation(t *testing.T) {
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha()}, "alpha")
	for _, target := range []string{
		"/infrastructure?cluster=alpha&open=alpha-n02",
		"/infrastructure/node-pods?cluster=alpha&node=alpha-n01&fragment=1",
	} {
		_, body := fxGet(t, srv, target)
		if strings.Contains(body, "last known") || strings.Contains(body, "Stale data.") {
			t.Errorf("%s: reporting cluster labelled stale", target)
		}
		if !strings.Contains(body, "tone-good") {
			t.Errorf("%s: reporting cluster lost its live health tone", target)
		}
	}
}

// The aggregate view never includes a stale cluster's rows, so it never
// needs last-known labels; the stale cluster is listed as excluded.
func TestAggregateNodesExcludeStaleClusterRows(t *testing.T) {
	srv := fleetServer()
	srv.states["beta"].observation.CompletedAt = time.Now().Add(-time.Hour)
	code, body := fxGet(t, srv, "/infrastructure?scope=all")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if strings.Contains(body, `data-cluster="beta"`) || strings.Contains(body, "last known") {
		t.Fatal("stale cluster rows must be excluded from the aggregate")
	}
	if !strings.Contains(body, `<b>beta</b> <span class="nd-state">Stale</span>`) {
		t.Fatal("stale cluster must be listed as excluded")
	}
}
