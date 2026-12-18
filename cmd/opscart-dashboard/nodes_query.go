package main

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
)

const (
	nodesPageSize    = 25
	nodesTabNodes    = "nodes"
	nodesTabPools    = "pools"
	nodesTabCapacity = "capacity"
)

var (
	nodeConditionFilters = []struct{ Value, Label string }{
		{"ready", "Ready"}, {"notready", "Not ready"}, {"unknown", "Readiness unknown"},
		{"pressure", "Under pressure"}, {"network", "Network unavailable"}, {"cordoned",
			"Scheduling disabled"},
	}
	nodeSortKeys = map[string]bool{
		"node": true, "cluster": true, "status": true, "cpu": true, "mem": true, "pods": true,
		"kubelet": true,
	}
)

// nodesQuery is the validated page state carried in the URL, so filters,
// sorting, pagination and the open node survive reloads and links without
// client state. Unknown values fall back to defaults rather than failing.
type nodesQuery struct {
	AllScope          bool
	Cluster           string
	Tab, Search, Pool string
	Cond, Sort, Dir   string
	Page              int
	OpenCluster, Open string
	pageSet           bool
}

func parseNodesQuery(v url.Values, allScope bool, cluster string) nodesQuery {
	q := nodesQuery{AllScope: allScope, Cluster: cluster, Tab: nodesTabNodes, Page: 1, Dir: "asc"}
	if v.Get("tab") == nodesTabPools {
		q.Tab = nodesTabPools
	} else if v.Get("tab") == nodesTabCapacity {
		q.Tab = nodesTabCapacity
	}
	q.Search = strings.TrimSpace(v.Get("q"))
	q.Pool = v.Get("pool")
	for _, f := range nodeConditionFilters {
		if v.Get("cond") == f.Value {
			q.Cond = f.Value
		}
	}
	if nodeSortKeys[v.Get("sort")] {
		q.Sort = v.Get("sort")
	}
	if v.Get("dir") == "desc" {
		q.Dir = "desc"
	}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n >= 1 {
		q.Page, q.pageSet = n, true
	}
	q.Open = v.Get("open")
	if q.AllScope {
		q.OpenCluster = v.Get("open_cluster")
	} else {
		q.OpenCluster = cluster
	}
	return q
}

func (q nodesQuery) Filtered() bool { return q.Search != "" || q.Pool != "" || q.Cond != "" }

// With returns a modified copy; callers adjust only what a link changes.
func (q nodesQuery) With(change func(*nodesQuery)) nodesQuery {
	change(&q)
	return q
}

// Values encodes the state. Scope is always explicit: scope=all for the
// aggregated view, otherwise the single cluster, so a link can never be
// reinterpreted as a different scope.
func (q nodesQuery) Values() url.Values {
	v := url.Values{}
	if q.AllScope {
		v.Set("scope", "all")
	} else if q.Cluster != "" {
		v.Set("cluster", q.Cluster)
	}
	set := func(key, val string) {
		if val != "" {
			v.Set(key, val)
		}
	}
	if q.Tab != nodesTabNodes {
		v.Set("tab", q.Tab)
	}
	set("q", q.Search)
	set("pool", q.Pool)
	set("cond", q.Cond)
	set("sort", q.Sort)
	if q.Sort != "" && q.Dir == "desc" {
		v.Set("dir", "desc")
	}
	if q.Page > 1 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	set("open", q.Open)
	if q.AllScope {
		set("open_cluster", q.OpenCluster)
	}
	return v
}

func (q nodesQuery) Href() string {
	if enc := q.Values().Encode(); enc != "" {
		return "/infrastructure?" + enc
	}
	return "/infrastructure"
}

func (q nodesQuery) CapacityHref() string {
	return nodesQuery{AllScope: q.AllScope, Cluster: q.Cluster, Tab: nodesTabCapacity}.Href()
}

// SortHref toggles direction on the active column and otherwise sorts the
// column ascending, always returning to the first page.
func (q nodesQuery) SortHref(key string) string {
	return q.With(func(n *nodesQuery) {
		n.Page, n.Open, n.OpenCluster = 1, "", ""
		if n.Sort == key && n.Dir == "asc" {
			n.Dir = "desc"
		} else {
			n.Sort, n.Dir = key, "asc"
		}
	}).Href()
}

// SortState is the aria-sort value for a column header.
func (q nodesQuery) SortState(key string) string {
	switch {
	case q.Sort != key:
		return "none"
	case q.Dir == "desc":
		return "descending"
	default:
		return "ascending"
	}
}

func (q nodesQuery) matches(n nodeRow) bool {
	if q.Search != "" && !strings.Contains(strings.ToLower(n.Name), strings.ToLower(q.Search)) {
		return false
	}
	if q.Pool != "" && n.Pool != q.Pool {
		return false
	}
	switch q.Cond {
	case "ready", "notready", "unknown":
		return n.Status == q.Cond
	case "pressure":
		return n.UnderPressure()
	case "network":
		return n.NetworkDown
	case "cordoned":
		return n.Cordoned
	}
	return true
}

func (q nodesQuery) filter(rows []nodeRow) []nodeRow {
	var out []nodeRow
	for _, n := range rows {
		if q.matches(n) {
			out = append(out, n)
		}
	}
	return out
}

func statusRank(status string, pressure bool) int {
	switch {
	case status == nodeStatusNotReady:
		return 0
	case status == nodeStatusUnknown:
		return 1
	case pressure:
		return 2
	default:
		return 3
	}
}

// sortNodeRows orders rows deterministically. Unknown capacity always sorts
// last, in either direction, so missing evidence never reads as 0%.
func (q nodesQuery) sortRows(rows []nodeRow) {
	less := func(a, b nodeRow) (lt, decided bool) {
		switch q.Sort {
		case "node":
			return a.Name < b.Name, a.Name != b.Name
		case "cluster":
			return a.ClusterLabel < b.ClusterLabel, a.ClusterLabel != b.ClusterLabel
		case "status":
			ra, rb := statusRank(a.Status, a.UnderPressure()), statusRank(b.Status, b.UnderPressure())
			return ra < rb, ra != rb
		case "pods":
			return a.Pods < b.Pods, a.Pods != b.Pods
		case "kubelet":
			return a.Kubelet < b.Kubelet, a.Kubelet != b.Kubelet
		}
		return false, false
	}
	desc := q.Dir == "desc"
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if q.Sort == "cpu" || q.Sort == "mem" {
			sa, sb := a.CPU, b.CPU
			if q.Sort == "mem" {
				sa, sb = a.Mem, b.Mem
			}
			if sa.Known() != sb.Known() {
				return sa.Known()
			}
			if sa.Known() && sa.Pct() != sb.Pct() {
				return (sa.Pct() < sb.Pct()) != desc
			}
		} else if lt, decided := less(a, b); decided {
			return lt != desc
		}
		return defaultNodeOrder(a, b)
	})
}

// defaultNodeOrder is the stable tie-break and the unsorted order: cluster,
// then node name, so identically named nodes in different clusters stay apart.
func defaultNodeOrder(a, b nodeRow) bool {
	if a.ClusterLabel != b.ClusterLabel {
		return a.ClusterLabel < b.ClusterLabel
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Cluster < b.Cluster
}

// nodesPager describes the visible window of a result set.
type nodesPager struct {
	Page, Pages, Total, From, To int
	PrevHref, NextHref           string
}

// paginate returns the page slice. When the URL names an open node and no
// explicit page, the page that contains it is chosen so deep links land on
// the right row.
func (q nodesQuery) paginate(rows []nodeRow) ([]nodeRow, nodesPager, nodesQuery) {
	p := nodesPager{Total: len(rows), Pages: max(1, (len(rows)+nodesPageSize-1)/nodesPageSize)}
	if q.Open != "" && !q.pageSet {
		for i, n := range rows {
			if n.Name == q.Open && (!q.AllScope || n.Cluster == q.OpenCluster) {
				q.Page = i/nodesPageSize + 1
			}
		}
	}
	q.Page = min(max(q.Page, 1), p.Pages)
	p.Page = q.Page
	start := (q.Page - 1) * nodesPageSize
	end := min(start+nodesPageSize, len(rows))
	if len(rows) > 0 {
		p.From, p.To = start+1, end
	}
	toPage := func(n int) string {
		return q.With(func(x *nodesQuery) { x.Page, x.Open, x.OpenCluster = n, "", "" }).Href()
	}
	if q.Page > 1 {
		p.PrevHref = toPage(q.Page - 1)
	}
	if q.Page < p.Pages {
		p.NextHref = toPage(q.Page + 1)
	}
	return rows[start:end], p, q
}
