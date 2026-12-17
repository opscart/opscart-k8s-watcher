package main

import (
	"bytes"
	"errors"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// incidentsPage is the Incidents registry: retained operational history,
// separate from War Room's live triage. Counts here are incident records;
// live findings appear only as a labelled figure from reporting clusters.
type incidentsPage struct {
	Sidebar     template.HTML
	Q           incidentsQuery
	ScopeLabel  string
	LastScan    timeLabel
	Clusters    []clusterEvidence
	Reporting   int
	NotCurrent  int
	LiveCrit    int
	WarRoom     []struct{ Label, Href string }
	Counts      store.RegistryCounts
	Facets      store.RegistryFacets
	Groups      []groupView
	Findings    []findingView
	Pager       incidentsPager
	Unsupported bool
	LoadError   bool
	Severities  []string
	Statuses    []struct{ Value, Label string }
	Scopes      []struct{ Value, Label string }
}

type incidentsPager struct {
	From, To, Total, Page, Pages int
	PrevHref, NextHref           string
	Noun                         string
}

var errIncidentScope = errors.New("invalid incidents scope")

// incidentScope validates the request's scope strictly, before any default
// is applied: at most one cluster and one scope parameter, never both, and
// an explicit cluster must name a configured cluster (see incidentCluster).
// Without either parameter the first configured cluster is used.
func (srv *server) incidentScope(r *http.Request) (incidentsQuery, []string, error) {
	v := r.URL.Query()
	clusters, scopes := v["cluster"], v["scope"]
	if len(clusters) > 1 || len(scopes) > 1 || (len(clusters) == 1 && len(scopes) == 1) {
		return incidentsQuery{}, nil, errIncidentScope
	}
	if len(scopes) == 1 {
		if scopes[0] != "all" {
			return incidentsQuery{}, nil, errIncidentScope
		}
		if len(srv.clusterList) > 1 {
			return parseIncidentsQuery(v, true, ""), slices.Clone(srv.clusterList), nil
		}
	}
	ctx := srv.clusterList[0]
	if len(clusters) == 1 {
		var ok bool
		if ctx, ok = srv.incidentCluster(clusters[0]); !ok {
			return incidentsQuery{}, nil, errIncidentScope
		}
	}
	return parseIncidentsQuery(v, false, ctx), []string{ctx}, nil
}

// incidentCluster resolves an explicitly requested cluster identity. The
// unnamed current context is linked across the dashboard both as an empty
// value and as "current-context"; either is accepted only when that unnamed
// cluster is configured, never as a fallback to another cluster.
func (srv *server) incidentCluster(requested string) (string, bool) {
	if requested == displayName("") {
		requested = ""
	}
	return requested, slices.Contains(srv.clusterList, requested)
}

// incidentEvidence reads each cluster's availability and, only for
// reporting clusters, its current findings. It reads published state only
// and makes no Kubernetes requests.
func (srv *server) incidentEvidence(clusters []string, now time.Time) (map[string]clusterEvidence, int) {
	out := make(map[string]clusterEvidence, len(clusters))
	critical := 0
	for _, ctx := range clusters {
		state := srv.getState(ctx)
		av := state.availability(now)
		state.mu.RLock()
		scan := state.scan
		state.mu.RUnlock()
		ev := clusterEvidence{Label: displayName(ctx), State: av.State, Reason: av.Reason,
			LastScan: av.LastScan, Reporting: av.State == availReporting && scan != nil}
		if ev.Reporting {
			ev.live = liveFindings(scan)
			critical += countCriticalIssues(scan)
		}
		out[ctx] = ev
	}
	return out, critical
}

func (srv *server) handleIncidentsPage(w http.ResponseWriter, r *http.Request) {
	q, clusters, err := srv.incidentScope(r)
	if err != nil {
		http.Error(w, "unknown cluster or scope", http.StatusBadRequest)
		return
	}
	now := time.Now()
	evidence, critical := srv.incidentEvidence(clusters, now)
	page := incidentsPage{Q: q, LiveCrit: critical, Severities: incidentSeverities,
		Statuses: incidentStatuses, Scopes: incidentScopes}
	page.describeScope(clusters, evidence, now)
	page.Sidebar = srv.incidentsSidebar(q, page.ScopeLabel, critical)

	status := http.StatusOK
	if reg, ok := srv.db.(store.IncidentRegistry); !ok {
		page.Unsupported = true
	} else if err := page.load(reg, clusters, evidence, now); err != nil {
		log.Printf("incidents registry: %v", err)
		page = page.failed()
		status = http.StatusInternalServerError
	}
	writeIncidentsPage(w, page, status)
}

func (p *incidentsPage) describeScope(clusters []string, ev map[string]clusterEvidence, now time.Time) {
	for _, ctx := range clusters {
		c := ev[ctx]
		p.Clusters = append(p.Clusters, c)
		if c.Reporting {
			p.Reporting++
			p.WarRoom = append(p.WarRoom, struct{ Label, Href string }{
				c.Label, "/warroom?" + url.Values{"cluster": {displayName(ctx)}}.Encode()})
		} else {
			p.NotCurrent++
		}
	}
	if p.Q.AllScope {
		p.ScopeLabel = "All clusters"
		return
	}
	p.ScopeLabel = displayName(p.Q.Cluster)
	p.LastScan = newTimeLabel(ev[p.Q.Cluster].LastScan, now)
}

// load fills the registry sections. Any database error aborts the page so
// a failed read is never shown as an empty registry.
func (p *incidentsPage) load(reg store.IncidentRegistry, clusters []string, ev map[string]clusterEvidence, now time.Time) error {
	rq := p.Q.registry(clusters)
	var err error
	if p.Facets, err = reg.RegistryFacets(clusters); err != nil {
		return err
	}
	if p.Counts, err = reg.CountRegistry(rq); err != nil {
		return err
	}
	var total int
	if p.Q.View == incidentViewIncident {
		var items []store.RegistryIncident
		if items, total, err = reg.QueryRegistryIncidents(rq); err != nil {
			return err
		}
		for _, inc := range items {
			p.Findings = append(p.Findings, newFindingView(inc, ev[inc.Cluster], now))
		}
		p.Pager = newIncidentsPager(p.Q, total, len(items), rq.PerPage, "incident record")
		return nil
	}
	var groups []store.IncidentGroup
	if groups, total, err = reg.QueryIncidentGroups(rq); err != nil {
		return err
	}
	for _, g := range groups {
		p.Groups = append(p.Groups, newGroupView(g, ev[g.Cluster], p.Q.Open, now))
	}
	p.Pager = newIncidentsPager(p.Q, total, len(groups), rq.PerPage, "resource")
	return nil
}

// failed keeps the page frame but drops every partially loaded result.
func (p incidentsPage) failed() incidentsPage {
	p.LoadError = true
	p.Counts, p.Facets, p.Groups, p.Findings = store.RegistryCounts{}, store.RegistryFacets{}, nil, nil
	p.Pager = incidentsPager{}
	return p
}

func newIncidentsPager(q incidentsQuery, total, shown, size int, noun string) incidentsPager {
	pages := max((total+size-1)/size, 1)
	p := incidentsPager{Total: total, Page: q.Page, Pages: pages, Noun: noun}
	if shown > 0 {
		p.From = (q.Page-1)*size + 1
		p.To = p.From + shown - 1
	}
	if q.Page > 1 {
		p.PrevHref = q.PageHref(min(q.Page-1, pages))
	}
	if q.Page < pages {
		p.NextHref = q.PageHref(q.Page + 1)
	}
	return p
}

// Filtered reports whether filters other than the default status apply.
func (p incidentsPage) Filtered() bool { return p.Q.Filtered() }

// Colspan is the number of columns in the grouped table.
func (p incidentsPage) Colspan() int {
	if p.Q.AllScope {
		return 7
	}
	return 6
}

// incidentsSidebar renders the shared sidebar. Here the picker's "All
// clusters" entry stays on Incidents (scope=all) and cluster entries keep
// the selected view, as on Nodes. Other navigation is unchanged.
func (srv *server) incidentsSidebar(q incidentsQuery, label string, critical int) template.HTML {
	ctx := q.Cluster
	if q.AllScope {
		ctx, critical = srv.clusterList[0], 0
	}
	data := sidebarDataFor("incidents", ctx, label, srv.clusterList, critical)
	all := sidebarScope{AllHref: incidentsQuery{AllScope: true, View: q.View,
		Status: store.RegistryStatusOpen}.Href(), AllCurrent: q.AllScope}
	for i := range data.Clusters {
		target := srv.clusterList[i]
		data.Clusters[i].Href = incidentsQuery{Cluster: target, View: q.View,
			Status: store.RegistryStatusOpen}.Href()
		data.Clusters[i].IsActive = !q.AllScope && target == q.Cluster
		data.Clusters[i].sidebarScope = all
	}
	data.IncidentsHref = q.ClearHref()
	return template.HTML(renderSidebar(data))
}

// isAggregatedIncidentsRequest reports whether r is the all-clusters
// Incidents view, which shows each cluster's availability itself.
func (srv *server) isAggregatedIncidentsRequest(r *http.Request) bool {
	return (r.URL.Path == "/incidents" || r.URL.Path == "/incidents/export.csv") &&
		r.URL.Query().Get("scope") == "all" && len(srv.clusterList) > 1
}

var incidentsTmpl = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("incidents.html").Funcs(template.FuncMap{
		"issueLabel": issueTypeLabel,
		"title": func(s string) string {
			if s == "" {
				return s
			}
			return strings.ToUpper(s[:1]) + s[1:]
		},
	}).ParseFS(templateFS, "templates/base.html", "templates/incidents.html"))
})

func writeIncidentsPage(w http.ResponseWriter, page incidentsPage, status int) {
	var buf bytes.Buffer
	if err := incidentsTmpl().Execute(&buf, page); err != nil {
		log.Printf("incidents template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
