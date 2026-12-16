package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
)

func manyNodes(n int) *clusterScan {
	var nodes []*corev1.Node
	var infos []models.NodeInfo
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("node-%02d", i)
		nodes = append(nodes, fxNode(name))
		infos = append(infos, fxInfo(name, "default", "z", float64(i%4), 4, 1, 16))
	}
	return fxScan(nodes, infos, nil)
}

func TestNodesQueryParsingFallsBackToDefaults(t *testing.T) {
	q := parseNodesQuery(url.Values{"tab": {"bogus"}, "cond": {"x"}, "sort": {"evil"},
		"dir": {"sideways"}, "page": {"-3"}}, false, "c")
	if q.Tab != nodesTabNodes || q.Cond != "" || q.Sort != "" || q.Dir != "asc" || q.Page != 1 {
		t.Fatalf("q = %+v", q)
	}
	if href := q.Href(); href != "/infrastructure?cluster=c" {
		t.Fatalf("default state must produce a bare link, got %s", href)
	}
	all := parseNodesQuery(url.Values{"scope": {"all"}, "tab": {"pools"}}, true, "")
	if h := all.Href(); h != "/infrastructure?scope=all&tab=pools" {
		t.Fatalf("href = %s", h)
	}
}

func TestNodesFilterBySearchPoolAndCondition(t *testing.T) {
	scan := fxAlpha()
	rows := buildNodeRows("alpha", scan, fixtureNow)
	count := func(q nodesQuery) int { return len(q.filter(rows)) }
	if count(nodesQuery{Search: "N0"}) != 3 || count(nodesQuery{Search: "shared"}) != 1 {
		t.Fatal("search must be a case-insensitive node-name match")
	}
	if count(nodesQuery{Pool: "batch"}) != 1 || count(nodesQuery{Cond: "pressure"}) != 1 ||
		count(nodesQuery{Cond: "ready"}) != 4 || count(nodesQuery{Cond: "notready"}) != 0 {
		t.Fatal("pool/condition filters wrong")
	}
	if count(nodesQuery{Pool: "batch", Cond: "ready",
		Search: "n03"}) != 1 || count(nodesQuery{Pool: "batch", Search: "n01"}) != 0 {
		t.Fatal("filters must combine")
	}
}

func TestNodesSortUnknownCapacityAlwaysLast(t *testing.T) {
	scan := fxScan([]*corev1.Node{fxNode("a"), fxNode("b"), fxNode("c")}, []models.NodeInfo{
		fxInfo("a", "p", "z", 1, 4, 1, 4), fxInfo("b", "p", "z", 3, 4, 1, 4), fxInfo("c", "p", "z",
			1, 0, 1, 4)}, nil)
	for _, dir := range []string{"asc", "desc"} {
		rows := buildNodeRows("c", scan, fixtureNow)
		nodesQuery{Sort: "cpu", Dir: dir}.sortRows(rows)
		if rows[2].Name != "c" {
			t.Fatalf("%s: zero-allocatable node must sort last, got %s", dir, rows[2].Name)
		}
		if (dir == "asc") != (rows[0].Name == "a") {
			t.Fatalf("%s: order = %s,%s", dir, rows[0].Name, rows[1].Name)
		}
	}
}

func TestNodesSortHrefTogglesAndResetsPage(t *testing.T) {
	q := nodesQuery{Cluster: "c", Tab: nodesTabNodes, Page: 3, Open: "x", Dir: "asc"}
	first := q.SortHref("pods")
	if strings.Contains(first, "page=") || strings.Contains(first,
		"open=") || !strings.Contains(first, "sort=pods") {
		t.Fatalf("first = %s", first)
	}
	second := q.With(func(n *nodesQuery) { n.Sort = "pods" }).SortHref("pods")
	if !strings.Contains(second, "dir=desc") {
		t.Fatalf("second click must reverse: %s", second)
	}
	if q.With(func(n *nodesQuery) { n.Sort, n.Dir = "pods", "desc" }).SortState("pods") != "descending" {
		t.Fatal("aria-sort state wrong")
	}
}

func TestNodesPaginationAndOpenNodeLandsOnItsPage(t *testing.T) {
	rows := buildNodeRows("c", manyNodes(60), fixtureNow)
	q := nodesQuery{Cluster: "c", Page: 1, Dir: "asc"}
	page, pager, _ := q.paginate(rows)
	if len(page) != nodesPageSize || pager.Pages != 3 || pager.From != 1 || pager.To != 25 || pager.PrevHref != "" || pager.NextHref == "" {
		t.Fatalf("pager = %+v", pager)
	}
	_, _, q2 := nodesQuery{Cluster: "c", OpenCluster: "c", Open: "node-52", Page: 1,
		Dir: "asc"}.paginate(rows)
	if q2.Page != 3 {
		t.Fatalf("deep link opened page %d, want 3", q2.Page)
	}
	last, pager, _ := nodesQuery{Page: 99, Dir: "asc"}.paginate(rows)
	if pager.Page != 3 || len(last) != 10 {
		t.Fatalf("out-of-range page must clamp: %+v", pager)
	}
}

var nodeGroup = regexp.MustCompile(`^[^"]*" data-cluster="([^"]*)" data-node="([^"]*)"`)

// nodeGroups splits a rendered page into one chunk per node <tbody>.
func nodeGroups(body string) [][]string {
	var out [][]string
	for _, chunk := range strings.Split(body, `<tbody class="nd-node`)[1:] {
		m := nodeGroup.FindStringSubmatch(chunk)
		out = append(out, []string{chunk, m[1], m[2], chunk})
	}
	return out
}

// Every node's detail row lives in the same <tbody> as its own summary row,
// so sorting and paging can never pair a detail with the wrong node.
func TestNodesDetailStaysPairedWithNodeAfterSortAndPaging(t *testing.T) {
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha(), "beta": fxBeta()}, "alpha", "beta")
	for _, target := range []string{
		"/infrastructure?scope=all&sort=pods&dir=desc", "/infrastructure?scope=all&sort=cpu",
		"/infrastructure?scope=all&sort=cluster&dir=desc",
	} {
		_, body := fxGet(t, srv, target)
		groups := nodeGroups(body)
		if len(groups) != 6 {
			t.Fatalf("%s: %d node groups", target, len(groups))
		}
		for _, g := range groups {
			cluster, node, inner := g[1], g[2], g[3]
			if !strings.Contains(inner, `data-label="Node"><button`) || !strings.Contains(inner, `<span class="nd-name">`+node+`</span>`) {
				t.Fatalf("%s: summary row does not belong to %s", target, node)
			}
			want := "node=" + url.QueryEscape(node) + "&amp;cluster=" + cluster
			if !strings.Contains(inner, "cluster="+cluster) || !strings.Contains(inner,
				"node="+url.QueryEscape(node)) {
				t.Fatalf("%s: detail of %s/%s carries another node's links (%s)", target, cluster, node, want)
			}
		}
	}
}
