package main

import (
	"bytes"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

const nodePodsPageSize = 20

var (
	nodePodsTmpl = sync.OnceValue(func() *template.Template {
		return template.Must(template.New("node_pods.html").ParseFS(templateFS,
			"templates/base.html", "templates/node_partials.html", "templates/node_pods.html"))
	})
	nodeIncidentsTmpl = sync.OnceValue(func() *template.Template {
		return template.Must(template.New("node_incidents.html").ParseFS(templateFS,
			"templates/base.html", "templates/node_incidents.html"))
	})
)

// cachedNodeRow resolves one node of the request's cluster from that
// cluster's already-published scan. Drilldowns never refresh or call
// Kubernetes: they read the same cached scan the inventory was built from.
func (srv *server) cachedNodeRow(w http.ResponseWriter, r *http.Request) (nodeRow, string, bool) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	if scan == nil {
		srv.writeUnavailable(w, r, ctx)
		return nodeRow{}, ctx, false
	}
	name := r.URL.Query().Get("node")
	for _, n := range lastKnownRows(buildNodeRows(ctx, scan, time.Now()), srv.nodesStale(ctx)) {
		if n.Name == name {
			return n, ctx, true
		}
	}
	http.Error(w, "node not found in this cluster", http.StatusNotFound)
	return nodeRow{}, ctx, false
}

type nodePodsPage struct {
	Sidebar         template.HTML
	Node            nodeRow
	Fragment        bool
	StaleNotice     template.HTML
	Search          string
	Pods            []podRow
	Total, Matching int
	From, To        int
	Page, Pages     int
	PrevHref        string
	NextHref        string
	FormHref        string
	ClearHref       string
	Unlisted        bool
	NodesHref       string
}

func (srv *server) handleNodePods(w http.ResponseWriter, r *http.Request) {
	node, ctx, ok := srv.cachedNodeRow(w, r)
	if !ok {
		return
	}
	v := r.URL.Query()
	page := nodePodsPage{Node: node, Fragment: v.Get("fragment") == "1",
		Search:   strings.TrimSpace(v.Get("q")),
		Unlisted: !node.PodsListed, Total: node.Pods}
	var matching []podRow
	for _, p := range buildPodRows(node, make(findingsCache)) {
		if page.Search == "" || p.matches(page.Search) {
			matching = append(matching, p)
		}
	}
	n, _ := strconv.Atoi(v.Get("page"))
	page.Matching, page.Pages = len(matching), max(1, (len(matching)+nodePodsPageSize-1)/nodePodsPageSize)
	page.Page = min(max(n, 1), page.Pages)
	start := (page.Page - 1) * nodePodsPageSize
	end := min(start+nodePodsPageSize, len(matching))
	page.Pods = matching[start:end]
	if len(matching) > 0 {
		page.From, page.To = start+1, end
	}
	link := func(pageNo int, search string) string {
		q := url.Values{"node": {node.Name}}
		if ctx != "" {
			q.Set("cluster", ctx)
		}
		if search != "" {
			q.Set("q", search)
		}
		if pageNo > 1 {
			q.Set("page", strconv.Itoa(pageNo))
		}
		return "/infrastructure/node-pods?" + q.Encode()
	}
	page.FormHref = link(1, page.Search)
	page.ClearHref = link(1, "")
	if page.Page > 1 {
		page.PrevHref = link(page.Page-1, page.Search)
	}
	if page.Page < page.Pages {
		page.NextHref = link(page.Page+1, page.Search)
	}
	page.NodesHref = nodesQuery{Cluster: ctx, Tab: nodesTabNodes, Open: node.Name, OpenCluster: ctx}.Href()
	if page.Fragment {
		// A fragment has no <main>, so the stale middleware cannot place
		// its notice; the fragment carries its own on every load.
		if av := srv.getState(ctx).availability(time.Now()); av.State == availStale {
			page.StaleNotice = template.HTML(staleNoticeHTML(av, time.Now()))
		}
	} else {
		page.Sidebar = srv.nodesSidebar(nodesQuery{Cluster: ctx, Tab: nodesTabNodes}, displayName(ctx), 0)
	}
	renderNodeTemplate(w, nodePodsTmpl(), "node_pods.html", page)
}

func renderNodeTemplate(w http.ResponseWriter, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("%s: %v", name, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

type nodeIncident struct {
	store.IncidentSummary
	URL, Scope string
}

type nodeIncidentsPage struct {
	Sidebar   template.HTML
	Node      nodeRow
	Incidents []nodeIncident
	Failed    bool
	// Truncated is set when a bounded history read stopped at its limit, so
	// older incidents may exist that this page did not examine.
	Truncated bool
	NodesHref string
}

// incidentScanLimit bounds the rows read per store query. It is a variable
// only so tests can exercise truncation without thousands of fixtures.
var incidentScanLimit = 1000

// queryNodeIncidents reads only what can match this node instead of the
// cluster's whole retained history: a text query on the node name for node
// conditions, and one namespace-scoped query per namespace that currently has
// a pod on the node. Both are newest-first and capped at incidentScanLimit
// rows, and the result reports when a cap was hit.
func queryNodeIncidents(db store.Store, node nodeRow, cluster string) ([]nodeIncident, bool, error) {
	byNs := map[string]bool{}
	if node.scan != nil {
		for _, p := range node.scan.nodePods[node.Name] {
			byNs[p.Namespace] = true
		}
	}
	filters := []store.IncidentFilter{{Cluster: cluster, Text: node.Name}}
	for ns := range byNs {
		filters = append(filters, store.IncidentFilter{Cluster: cluster, Namespace: ns})
	}
	var rows []store.IncidentSummary
	truncated := false
	for _, f := range filters {
		f.SortBy, f.SortDesc = "last_seen", true
		items, cut, err := queryIncidentsBounded(db, f, incidentScanLimit)
		if err != nil {
			return nil, false, err
		}
		rows, truncated = append(rows, items...), truncated || cut
	}
	return nodeScopedIncidents(dedupeIncidents(rows), node, cluster), truncated, nil
}

// queryIncidentsBounded pages through one filter until limit rows are read.
func queryIncidentsBounded(db store.Store, f store.IncidentFilter,
	limit int) ([]store.IncidentSummary, bool, error) {
	f.PerPage, f.Page = min(200, limit), 1
	var all []store.IncidentSummary
	for {
		items, total, err := db.QueryIncidents(f)
		if err != nil {
			return nil, false, err
		}
		all = append(all, items...)
		if len(all) >= total || len(items) == 0 {
			return all, false, nil
		}
		if len(all) >= limit {
			return all, true, nil
		}
		f.Page++
	}
}

func dedupeIncidents(in []store.IncidentSummary) []store.IncidentSummary {
	seen := make(map[string]bool, len(in))
	out := in[:0:0]
	for _, inc := range in {
		if k := inc.Fingerprint; !seen[k] {
			seen[k] = true
			out = append(out, inc)
		}
	}
	return out
}

// handleNodeIncidents lists incidents that are really associated with one
// node of one cluster: node-condition incidents that name this node exactly,
// and incidents whose pod is on this node in the current snapshot. OpsCart
// does not record historical pod placement, so incidents from pods that have
// since moved are not attributed, and the page says so.
func (srv *server) handleNodeIncidents(w http.ResponseWriter, r *http.Request) {
	node, ctx, ok := srv.cachedNodeRow(w, r)
	if !ok {
		return
	}
	page := nodeIncidentsPage{Node: node, NodesHref: nodesQuery{Cluster: ctx, Tab: nodesTabNodes,
		Open: node.Name, OpenCluster: ctx}.Href()}
	page.Sidebar = srv.nodesSidebar(nodesQuery{Cluster: ctx, Tab: nodesTabNodes}, displayName(ctx), 0)
	if srv.db == nil {
		page.Failed = true
	} else if found, truncated, err := queryNodeIncidents(srv.db, node, ctx); err != nil {
		page.Failed = true
	} else {
		page.Incidents, page.Truncated = found, truncated
	}
	renderNodeTemplate(w, nodeIncidentsTmpl(), "node_incidents.html", page)
}

func nodeScopedIncidents(all []store.IncidentSummary, node nodeRow, cluster string) []nodeIncident {
	placed := make(map[string]bool)
	if node.scan != nil {
		for _, p := range node.scan.nodePods[node.Name] {
			placed[p.Namespace+"/"+p.Name] = true
		}
	}
	var out []nodeIncident
	for _, inc := range all {
		switch {
		case isNodeIncidentFingerprint(inc.Fingerprint):
			if inc.Resource == node.Name {
				out = append(out, nodeIncident{inc, incidentNodeURL(inc, cluster), "Node condition"})
			}
		case placed[inc.Namespace+"/"+inc.Resource]:
			out = append(out, nodeIncident{inc, incidentPodURL(inc, cluster), "Pod currently on this node"})
		}
	}
	return out
}

func incidentNodeURL(inc store.IncidentSummary, cluster string) string {
	v := url.Values{"node": {inc.Resource}, "type": {inc.IssueType}, "from": {"incidents"}}
	if cluster != "" {
		v.Set("cluster", cluster)
	}
	return "/investigate?" + v.Encode()
}

func incidentPodURL(inc store.IncidentSummary, cluster string) string {
	v := url.Values{"pod": {inc.Resource}, "ns": {inc.Namespace}, "type": {inc.IssueType},
		"from": {"incidents"}}
	if cluster != "" {
		v.Set("cluster", cluster)
	}
	return "/investigate?" + v.Encode()
}
