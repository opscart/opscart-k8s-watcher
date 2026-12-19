package main

import (
	"bytes"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// nodeWorkloadPreview is how many pods the expanded detail lists before
// "View all pods".
const nodeWorkloadPreview = 3

var nodesTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("nodes.html").
		ParseFS(templateFS, "templates/base.html", "templates/node_partials.html", "templates/nodes.html"))
})

// nodeView is a node row plus the drilldown content for the visible page.
type nodeView struct {
	nodeRow
	ID, PodsHref, IncidentsHref string
	Open                        bool
	Preview                     []podRow
	PodsListed                  bool
	Placement                   nodePlacement
	Command                     kubectlCommand
}

func (n nodeView) PreviewCount() int { return len(n.Preview) }

type nodesPage struct {
	Sidebar                         template.HTML
	Q                               nodesQuery
	Subtitle, LastScan, ClusterName string
	Total, Ready, Pressure, PoolCnt int
	NodesHref, ReadyHref            string
	PressureHref, PoolsHref         string
	ClearHref                       string
	Nodes                           []nodeView
	Pools                           []poolRow
	PoolOptions                     []string
	CondOptions                     []struct{ Value, Label string }
	Pager                           nodesPager
	Reporting, Clusters             int
	Excluded                        []excludedCluster
	ClusterScans                    []excludedCluster
	Unavailable, NoNodes, NoMatch   bool
	// Stale labels the page's Ready values as last known.
	Stale   bool
	Colspan int
}

func (srv *server) handleInfrastructurePage(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	allScope := values.Get("scope") == "all" && len(srv.clusterList) > 1
	if scope := values.Get("scope"); scope != "" && scope != "all" {
		http.Error(w, "unknown scope", http.StatusBadRequest)
		return
	}
	if allScope && values.Has("cluster") {
		http.Error(w, "scope=all cannot be combined with cluster", http.StatusBadRequest)
		return
	}
	if allScope {
		if values.Get("tab") == nodesTabCapacity {
			srv.serveCapacitySimulation(w, r, "", nil, true)
			return
		}
		srv.serveNodesAll(w, parseNodesQuery(values, true, ""))
		return
	}
	ctx := srv.activeCtx(r)
	if values.Get("tab") == nodesTabCapacity {
		state := srv.getState(ctx)
		state.mu.RLock()
		scan := state.scan
		state.mu.RUnlock()
		srv.serveCapacitySimulation(w, r, ctx, scan, false)
		return
	}
	state := srv.getState(ctx)
	state.mu.RLock()
	scan, at := state.scan, state.observation.CompletedAt
	state.mu.RUnlock()
	if scan == nil {
		// refresh returns nil without a scan when another scan is already
		// in flight, so absence is rechecked rather than assumed.
		err := state.refresh(srv.clusterList)
		state.mu.RLock()
		scan, at = state.scan, state.observation.CompletedAt
		state.mu.RUnlock()
		if err != nil || scan == nil {
			srv.writeUnavailable(w, r, ctx)
			return
		}
	}
	if at.IsZero() && scan.report != nil {
		at = scan.report.Timestamp
	}
	q := parseNodesQuery(values, false, ctx)
	view := []clusterNodeView{{Cluster: ctx, Scan: scan, ScannedAt: at, Stale: srv.nodesStale(ctx)}}
	page := srv.buildNodesPage(q, view, nil, 1, time.Now())
	page.ClusterName = displayName(ctx)
	if scan.report != nil && scan.report.ClusterName != "" {
		page.ClusterName = scan.report.ClusterName
	}
	page.Subtitle = page.ClusterName
	page.Sidebar = srv.nodesSidebar(q, page.ClusterName, countCriticalIssues(scan))
	writeNodesPage(w, page, http.StatusOK)
}

// serveNodesAll answers the aggregated scope. It reads published snapshots
// only (no refresh), so one slow or failing cluster cannot delay the page.
func (srv *server) serveNodesAll(w http.ResponseWriter, q nodesQuery) {
	now := time.Now()
	reporting, excluded := srv.reportingClusters(now)
	page := srv.buildNodesPage(q, reporting, excluded, len(srv.clusterList), now)
	page.Subtitle = fmt.Sprintf("%d of %d clusters reporting", len(reporting), len(srv.clusterList))
	page.Sidebar = srv.nodesSidebar(q, "All clusters", 0)
	status := http.StatusOK
	if len(reporting) == 0 {
		status = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "20")
	}
	writeNodesPage(w, page, status)
}

func writeNodesPage(w http.ResponseWriter, page nodesPage, status int) {
	var buf bytes.Buffer
	if err := nodesTmpl().Execute(&buf, page); err != nil {
		log.Printf("nodes template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// buildNodesPage assembles one response from the reporting clusters. Totals
// cover reporting clusters only; excluded clusters are listed, never counted.
func (srv *server) buildNodesPage(q nodesQuery, views []clusterNodeView,
	excluded []excludedCluster, clusters int, now time.Time) nodesPage {
	var rows []nodeRow
	page := nodesPage{Q: q, Reporting: len(views), Clusters: clusters, Excluded: excluded,
		CondOptions: nodeConditionFilters, Colspan: 6}
	for _, v := range views {
		rows = append(rows, lastKnownRows(buildNodeRows(v.Cluster, v.Scan, now), v.Stale)...)
		page.Stale = page.Stale || v.Stale
	}
	if q.AllScope {
		page.Colspan = 7
		for _, v := range views {
			page.ClusterScans = append(page.ClusterScans, excludedCluster{
				Label: displayName(v.Cluster), State: availReporting,
				LastScan: lastScanText(v.ScannedAt, now)})
		}
	} else if len(views) == 1 && !views[0].ScannedAt.IsZero() {
		page.LastScan = lastScanText(views[0].ScannedAt, now)
	}
	page.Unavailable = len(views) == 0
	page.NoNodes = !page.Unavailable && len(rows) == 0
	page.tally(rows)
	page.setLinks()
	page.PoolOptions = poolNames(rows)
	if q.Tab == nodesTabPools {
		page.Pools = buildPoolRows(q.filter(rows), q)
		return page
	}
	filtered := q.filter(rows)
	q.sortRows(filtered)
	visible, pager, q := q.paginate(filtered)
	page.Q, page.Pager, page.NoMatch = q, pager, len(rows) > 0 && len(filtered) == 0
	page.Nodes = srv.buildNodeViews(q, visible)
	return page
}

func (p *nodesPage) tally(rows []nodeRow) {
	pools := make(map[[2]string]bool)
	for _, n := range rows {
		p.Total++
		if n.Status == nodeStatusReady {
			p.Ready++
		}
		if n.UnderPressure() {
			p.Pressure++
		}
		pools[[2]string{n.Cluster, n.Pool}] = true
	}
	p.PoolCnt = len(pools)
}

func (p *nodesPage) setLinks() {
	base := nodesQuery{AllScope: p.Q.AllScope, Cluster: p.Q.Cluster, Tab: nodesTabNodes, Page: 1, Dir: "asc"}
	p.NodesHref = base.Href()
	p.ReadyHref = base.With(func(n *nodesQuery) { n.Cond = "ready" }).Href()
	p.PressureHref = base.With(func(n *nodesQuery) { n.Cond = "pressure" }).Href()
	p.PoolsHref = base.With(func(n *nodesQuery) { n.Tab = nodesTabPools }).Href()
	p.ClearHref = p.Q.With(func(n *nodesQuery) {
		n.Search, n.Pool, n.Cond, n.Page, n.Open, n.OpenCluster = "", "", "", 1, "", ""
	}).Href()
}

func (srv *server) buildNodeViews(q nodesQuery, rows []nodeRow) []nodeView {
	cache := make(findingsCache)
	views := make([]nodeView, 0, len(rows))
	for i, n := range rows {
		v := nodeView{
			nodeRow: n, ID: fmt.Sprintf("nd-detail-%d", i),
			Open:          n.Name == q.Open && (!q.AllScope || n.Cluster == q.OpenCluster),
			PodsListed:    n.PodsListed,
			Placement:     buildNodePlacement(n.scan, n.Cluster, n.Name),
			Command:       srv.describeNodeCommand(n.Cluster, n.Name),
			PodsHref:      nodeDrilldownHref("/infrastructure/node-pods", n),
			IncidentsHref: nodeDrilldownHref("/infrastructure/node-incidents", n),
		}
		pods := buildPodRows(n, cache)
		v.Preview = pods[:min(len(pods), nodeWorkloadPreview)]
		views = append(views, v)
	}
	return views
}

// nodeDrilldownHref names exactly one node of one source cluster, whatever
// scope the current page is in.
func nodeDrilldownHref(path string, n nodeRow) string {
	v := url.Values{"node": {n.Name}}
	if n.Cluster != "" {
		v.Set("cluster", n.Cluster)
	}
	return path + "?" + v.Encode()
}
