package main

import (
	"html"
	"html/template"
	"net/http"
	"regexp"
	"time"
)

// clusterNodeView is one cluster's already-published scan. Nothing here
// triggers a refresh: the aggregated Nodes view only reads snapshots that
// exist, under the same locks and availability rules as the Fleet page.
type clusterNodeView struct {
	Cluster   string
	Scan      *clusterScan
	ScannedAt time.Time
}

// excludedCluster is a configured cluster whose data is left out of current
// totals. Reason is a sanitized availability category, never a raw error.
type excludedCluster struct {
	Label, State, Reason, LastScan string
}

// reportingClusters splits the configured clusters into those currently
// reporting and those excluded, using each cluster's own availability.
func (srv *server) reportingClusters(now time.Time) ([]clusterNodeView, []excludedCluster) {
	var reporting []clusterNodeView
	var excluded []excludedCluster
	for _, ctx := range srv.clusterList {
		state := srv.getState(ctx)
		av := state.availability(now)
		state.mu.RLock()
		scan, at := state.scan, state.observation.CompletedAt
		state.mu.RUnlock()
		if scan != nil && at.IsZero() && scan.report != nil {
			at = scan.report.Timestamp
		}
		if av.State == availReporting && scan != nil {
			reporting = append(reporting, clusterNodeView{Cluster: ctx, Scan: scan, ScannedAt: at})
			continue
		}
		excluded = append(excluded, excludedCluster{
			Label: displayName(ctx), State: av.State, Reason: av.Reason, LastScan: lastScanText(av.LastScan, now),
		})
	}
	return reporting, excluded
}

// lastScanText renders a cluster's own last successful scan, or says there
// was none. It is only ever shown per cluster, never as a fleet-wide time.
func lastScanText(at, now time.Time) string {
	if at.IsZero() {
		return "No successful scan"
	}
	return at.UTC().Format("2006-01-02 15:04:05 UTC") + " (" + humanAge(max(now.Sub(at), 0)) + " ago)"
}

var pickerAllLink = regexp.MustCompile(`<a class="picker-all" href="/fleet" ([^>]*)>`)

// nodesSidebar renders the shared sidebar for the Nodes page. On this page
// the picker's "All clusters" entry stays on Nodes (explicit scope=all)
// instead of leading to Fleet, and cluster entries keep the active tab. Other
// navigation is unchanged.
func (srv *server) nodesSidebar(q nodesQuery, clusterName string, critical int) template.HTML {
	ctx := q.Cluster
	if q.AllScope {
		ctx = srv.clusterList[0]
		clusterName = "All clusters"
	}
	data := sidebarDataFor("infrastructure", ctx, clusterName, srv.clusterList, critical)
	for i := range data.Clusters {
		target := srv.clusterList[i]
		data.Clusters[i].Href = nodesQuery{Cluster: target, Tab: q.Tab}.Href()
		data.Clusters[i].IsActive = !q.AllScope && target == q.Cluster
	}
	data.InfraHref = nodesQuery{Cluster: q.Cluster, AllScope: q.AllScope, Tab: nodesTabNodes}.Href()
	markup := renderSidebar(data)
	if len(srv.clusterList) > 1 {
		all := nodesQuery{AllScope: true, Tab: q.Tab}.Href()
		current := ""
		if q.AllScope {
			current = `aria-current="true"`
		}
		link := `<a class="picker-all" href="` + html.EscapeString(all) + `" ` + current + `>`
		markup = pickerAllLink.ReplaceAllLiteralString(markup, link)
	}
	return template.HTML(markup)
}

// isAggregatedNodesRequest reports whether r is the all-clusters Nodes view.
// That page lists each cluster's availability itself, so the single-cluster
// stale banner (which would wrongly describe only the first cluster) is not
// added to it.
func (srv *server) isAggregatedNodesRequest(r *http.Request) bool {
	return r.URL.Path == "/infrastructure" && r.URL.Query().Get("scope") == "all" &&
		len(srv.clusterList) > 1
}
