package main

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
)

func singleServer() *server {
	return fxServer(map[string]*clusterScan{"alpha": fxAlpha()}, "alpha")
}

func TestNodesPageSingleClusterRendersInventoryAndTiles(t *testing.T) {
	code, body := fxGet(t, singleServer(), "/infrastructure")
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	for _, want := range []string{
		"<h1>Nodes</h1>", "Last successful scan", "alpha-n01", "36%", "52%", "20</td>",
		`<strong>4</strong>Nodes`, `<strong>4</strong>Ready`, `<strong class="warn">1</strong>Under pressure`,
		`<strong>2</strong>Node pools`, "Requests as a share of allocatable capacity", `aria-label="Find a node by name"`,
		`aria-label="CPU requests 36% of allocatable: 1.44 of 4.00 cores"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, `<th scope="col" aria-sort="none"><a href="/infrastructure?cluster=alpha&amp;sort=cluster">Cluster`) {
		t.Error("cluster column must only appear when aggregated")
	}
	lower := strings.ToLower(body)
	for _, bad := range []string{"cpu usage", "memory usage", "utilization", "$/mo", "savings"} {
		if strings.Contains(lower, bad) {
			t.Errorf("page must not mention %q", bad)
		}
	}
}

func TestNodesPageTilesAreLinksToRealFilters(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure")
	for _, href := range []string{
		`href="/infrastructure?cluster=alpha"`, `href="/infrastructure?cluster=alpha&amp;cond=ready"`,
		`href="/infrastructure?cluster=alpha&amp;cond=pressure"`, `href="/infrastructure?cluster=alpha&amp;tab=pools"`,
	} {
		if !strings.Contains(body, href) {
			t.Errorf("missing tile link %s", href)
		}
	}
	_, filtered := fxGet(t, singleServer(), "/infrastructure?cluster=alpha&cond=pressure")
	if strings.Contains(filtered, `data-node="alpha-n01"`) || !strings.Contains(filtered, `data-node="alpha-n03"`) {
		t.Fatal("pressure filter must keep only pressured nodes")
	}
	if !strings.Contains(filtered, "Clear filters") || !strings.Contains(filtered, "(filtered)") {
		t.Fatal("active filters need a clear control and filtered count")
	}
}

func TestNodesPageEmptyStates(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure?cluster=alpha&q=zzz-none")
	if !strings.Contains(body, "No nodes match these filters") || !strings.Contains(body, "Clear filters") {
		t.Fatal("no-match state missing")
	}
	empty := fxServer(map[string]*clusterScan{"alpha": fxScan(nil, nil, nil)}, "alpha")
	_, body = fxGet(t, empty, "/infrastructure")
	if !strings.Contains(body, "No node inventory available") || strings.Contains(body, `<strong>0</strong>Ready`) {
		t.Fatalf("empty inventory must say unavailable, not show a healthy zero")
	}
}

func TestNodesPagePoolsTabKeepsExistingURL(t *testing.T) {
	code, body := fxGet(t, singleServer(), "/infrastructure?tab=pools")
	if code != 200 || !strings.Contains(body, `aria-label="Node pools"`) || !strings.Contains(body, "batch") ||
		!strings.Contains(body, `aria-current="page">Node pools`) {
		t.Fatalf("pools tab failed (%d)", code)
	}
	if !strings.Contains(body, `href="/infrastructure?cluster=alpha&amp;pool=batch"`) {
		t.Fatal("pool rows must link to that pool's nodes")
	}
	if strings.Contains(body, "$") {
		t.Fatal("pools view must not carry cost")
	}
}

func TestNodesPageEscapesExternalValues(t *testing.T) {
	evil := `<img src=x onerror=alert(1)>`
	node := fxNode("n1", func(n *corev1.Node) {
		n.Status.NodeInfo.OSImage = evil
		n.Spec.Taints = []corev1.Taint{{Key: evil, Effect: corev1.TaintEffectNoSchedule}}
		n.Status.Conditions = append(n.Status.Conditions,
			corev1.NodeCondition{Type: corev1.NodeNetworkUnavailable,
				Status: corev1.ConditionTrue, Message: evil, Reason: evil})
	})
	pod := fxPod(evil, "p<1>", "n1", corev1.PodRunning, 0, true)
	scan := fxScan([]*corev1.Node{node}, []models.NodeInfo{fxInfo("n1", evil, evil, 1, 2, 1, 2)},
		[]*corev1.Pod{pod})
	_, body := fxGet(t, fxServer(map[string]*clusterScan{"alpha": scan}, "alpha"), "/infrastructure")
	if strings.Contains(body, evil) || strings.Contains(body, "<img src=x") {
		t.Fatal("unescaped markup reached the page")
	}
	if !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatal("escaped value should still be shown")
	}
}

func TestNodesPageScopeAndClusterValidation(t *testing.T) {
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha(), "beta": fxBeta()}, "alpha", "beta")
	for target, want := range map[string]int{
		"/infrastructure?scope=bogus": 400, "/infrastructure?scope=all&cluster=alpha": 400,
		"/infrastructure?cluster=nope": 400, "/infrastructure?scope=all": 200,
		"/infrastructure?cluster=beta": 200,
	} {
		if code, _ := fxGet(t, srv, target); code != want {
			t.Errorf("%s: status %d, want %d", target, code, want)
		}
	}
}

func TestNodesPageSingleClusterInstallIgnoresAggregateScope(t *testing.T) {
	code, body := fxGet(t, singleServer(), "/infrastructure?scope=all")
	if code != 200 || strings.Contains(body, "clusters reporting") || strings.Contains(body, "scope=all") {
		t.Fatal("a one-cluster install has no aggregate view; the page must behave as single scope")
	}
}

func TestNodesPageShowsPoolAgeZoneKubeletInDetail(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure?open=alpha-n02")
	for _, want := range []string{"Node pool", "Node age", "Availability zone", "zone-a",
		"Kubernetes version", "Container runtime",
		"containerd 1.7.2", "Scheduling", "Taints", "role=worker"} {
		if !strings.Contains(body, want) {
			t.Errorf("detail missing %q", want)
		}
	}
	if !strings.Contains(body, `class="nd-node expanded" data-cluster="alpha" data-node="alpha-n02"`) ||
		strings.Count(body, `nd-node expanded`) != 1 {
		t.Fatal("exactly the requested node must be expanded")
	}
}
