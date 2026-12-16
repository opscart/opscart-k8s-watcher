package main

import (
	"sort"
	"strings"
)

// poolRow aggregates the nodes of one pool in one cluster. Pools are keyed by
// cluster plus name because two clusters can both have a pool called
// "default".
type poolRow struct {
	Cluster, ClusterLabel, Name string
	Nodes, Ready, NotReady      int
	Unknown, UnderPressure      int
	Pods                        int
	CPU, Mem                    resourceShare
	Zones, Kubelet              string
	NodesHref                   string
}

func buildPoolRows(rows []nodeRow, q nodesQuery) []poolRow {
	type key struct{ cluster, pool string }
	byKey := make(map[key]*poolRow)
	zones := make(map[key]map[string]bool)
	kubelets := make(map[key]map[string]bool)
	var order []key
	for _, n := range rows {
		k := key{n.Cluster, n.Pool}
		p := byKey[k]
		if p == nil {
			p = &poolRow{Cluster: n.Cluster, ClusterLabel: n.ClusterLabel, Name: n.Pool,
				CPU: cpuShare(0, 0, false), Mem: memShare(0, 0, false)}
			byKey[k], zones[k], kubelets[k] = p, map[string]bool{}, map[string]bool{}
			order = append(order, k)
		}
		p.Nodes++
		p.Pods += n.Pods
		switch n.Status {
		case nodeStatusReady:
			p.Ready++
		case nodeStatusNotReady:
			p.NotReady++
		default:
			p.Unknown++
		}
		if n.UnderPressure() {
			p.UnderPressure++
		}
		p.CPU, p.Mem = p.CPU.add(n.CPU), p.Mem.add(n.Mem)
		if n.Zone != "Not reported" {
			zones[k][n.Zone] = true
		}
		if n.Kubelet != "Not reported" {
			kubelets[k][n.Kubelet] = true
		}
	}
	out := make([]poolRow, 0, len(order))
	for _, k := range order {
		p := byKey[k]
		p.Zones, p.Kubelet = joinSet(zones[k], "Not reported"), kubeletSummary(kubelets[k])
		p.NodesHref = poolNodesQuery(q, *p).Href()
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClusterLabel != out[j].ClusterLabel {
			return out[i].ClusterLabel < out[j].ClusterLabel
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// poolNodesQuery links a pool row to the node list of its own cluster. Even
// from the aggregated view it resolves to exactly one source cluster.
func poolNodesQuery(q nodesQuery, p poolRow) nodesQuery {
	return nodesQuery{Cluster: p.Cluster, Tab: nodesTabNodes, Pool: p.Name, Page: 1, Dir: "asc",
		OpenCluster: p.Cluster}
}

func joinSet(set map[string]bool, empty string) string {
	if len(set) == 0 {
		return empty
	}
	items := make([]string, 0, len(set))
	for s := range set {
		items = append(items, s)
	}
	sort.Strings(items)
	return strings.Join(items, ", ")
}

func kubeletSummary(set map[string]bool) string {
	switch len(set) {
	case 0:
		return "Not reported"
	case 1:
		return joinSet(set, "")
	}
	return "Mixed (" + joinSet(set, "") + ")"
}

// poolNames lists distinct pool names for the filter control.
func poolNames(rows []nodeRow) []string {
	seen := make(map[string]bool)
	var names []string
	for _, n := range rows {
		if !seen[n.Pool] {
			seen[n.Pool] = true
			names = append(names, n.Pool)
		}
	}
	sort.Strings(names)
	return names
}
