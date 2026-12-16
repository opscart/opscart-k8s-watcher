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
	for _, n := range buildNodeRows(ctx, scan, time.Now()) {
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
	page := nodePodsPage{Node: node, Fragment: v.Get("fragment") == "1", Search: strings.TrimSpace(v.Get("q")),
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
	if !page.Fragment {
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
	NodesHref string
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
	} else if all, err := queryAllIncidentSummaries(srv.db, store.IncidentFilter{Cluster: ctx,
		SortBy: "last_seen", SortDesc: true}); err != nil {
		page.Failed = true
	} else {
		page.Incidents = nodeScopedIncidents(all, node, ctx)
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
	v := url.Values{"pod": {inc.Resource}, "ns": {inc.Namespace}, "type": {inc.IssueType}, "from": {"incidents"}}
	if cluster != "" {
		v.Set("cluster", cluster)
	}
	return "/investigate?" + v.Encode()
}
