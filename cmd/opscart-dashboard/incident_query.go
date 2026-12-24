package main

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

const (
	incidentViewWorkload = "workload"
	incidentViewIncident = "incident"
	incidentGroupPage    = 25
	incidentRecordPage   = 50
)

var (
	incidentSeverities = []string{"critical", "high", "medium", "low"}
	incidentStatuses   = []struct{ Value, Label string }{
		{store.RegistryStatusOpen, "Open"}, {store.RegistryStatusReopened, "Reopened"},
		{store.RegistryStatusResolved, "Resolved"}, {store.RegistryStatusAll, "All statuses"},
	}
	incidentScopes = []struct{ Value, Label string }{
		{store.ScopeWorkload, "Workloads"}, {store.ScopeNode, "Nodes"},
		{store.ScopeNamespace, "Namespaces"},
	}
	// Sort keys per view, with the direction a first click applies: "most"
	// first for measures, alphabetical for names.
	incidentGroupSorts = map[string]string{
		"severity": "desc", "last_seen": "desc", "count": "desc", "name": "asc", "cluster": "asc",
	}
	incidentRecordSorts = map[string]string{
		"severity": "desc", "first_seen": "desc", "last_seen": "desc", "restarts": "desc",
		"reopens": "desc", "cluster": "asc",
	}
)

// incidentsQuery is the validated Incidents page state carried in the URL:
// scope, view, filters, sorting, pagination and the expanded group survive
// reloads and shared links. Unknown values fall back to defaults.
type incidentsQuery struct {
	AllScope  bool
	Cluster   string
	View      string
	Search    string
	Namespace string
	IssueType string
	Severity  string
	Status    string
	Recurring bool
	Resource  string
	Sort, Dir string
	Page      int
	PerPage   int // chosen page size; 0 is the view's default
	Open      string
}

func parseIncidentsQuery(v url.Values, allScope bool, cluster string) incidentsQuery {
	q := incidentsQuery{AllScope: allScope, Cluster: cluster, View: incidentViewWorkload,
		Status: store.RegistryStatusOpen, Page: 1}
	if v.Get("view") == incidentViewIncident {
		q.View = incidentViewIncident
	}
	q.Search = strings.TrimSpace(v.Get("q"))
	q.Namespace = v.Get("ns")
	q.IssueType = store.CanonicalIssueType(v.Get("type"))
	q.Severity = oneOf(v.Get("severity"), incidentSeverities...)
	for _, s := range incidentStatuses {
		if v.Get("status") == s.Value {
			q.Status = s.Value
		}
	}
	q.Recurring = v.Get("recurring") == "1"
	for _, s := range incidentScopes {
		if v.Get("resource") == s.Value {
			q.Resource = s.Value
		}
	}
	if _, ok := q.sorts()[v.Get("sort")]; ok {
		q.Sort = v.Get("sort")
		q.Dir = q.sorts()[q.Sort]
		if d := v.Get("dir"); d == "asc" || d == "desc" {
			q.Dir = d
		}
	}
	if n, err := strconv.Atoi(v.Get("page")); err == nil && n > 1 {
		q.Page = n
	}
	q.PerPage = parsePageSize(v.Get("per_page"), 0)
	q.Open = v.Get("open")
	return q
}

func oneOf(v string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return ""
}

func (q incidentsQuery) sorts() map[string]string {
	if q.View == incidentViewIncident {
		return incidentRecordSorts
	}
	return incidentGroupSorts
}

// Filtered reports whether any narrowing beyond the default open status
// is applied.
func (q incidentsQuery) Filtered() bool {
	return q.Search != "" || q.Namespace != "" || q.IssueType != "" || q.Severity != "" ||
		q.Recurring || q.Resource != "" || q.Status != store.RegistryStatusOpen
}

// Narrowed reports whether the summary counts are filtered. It mirrors
// CountRegistry, which ignores status, severity and recurring for them.
func (q incidentsQuery) Narrowed() bool {
	return q.Search != "" || q.Namespace != "" || q.IssueType != "" || q.Resource != ""
}

// With returns a modified copy; callers adjust only what a link changes.
func (q incidentsQuery) With(change func(*incidentsQuery)) incidentsQuery {
	change(&q)
	return q
}

// Values encodes the state with scope always explicit, so a link names
// exactly one cluster or the aggregated view.
func (q incidentsQuery) Values() url.Values {
	v := url.Values{}
	if q.AllScope {
		v.Set("scope", "all")
	} else {
		v.Set("cluster", displayName(q.Cluster)) // "" is the unnamed current context
	}
	set := func(key, val string) {
		if val != "" {
			v.Set(key, val)
		}
	}
	if q.View != incidentViewWorkload {
		v.Set("view", q.View)
	}
	set("q", q.Search)
	set("ns", q.Namespace)
	set("type", q.IssueType)
	set("severity", q.Severity)
	if q.Status != store.RegistryStatusOpen {
		v.Set("status", q.Status)
	}
	if q.Recurring {
		v.Set("recurring", "1")
	}
	set("resource", q.Resource)
	if q.Sort != "" {
		v.Set("sort", q.Sort)
		v.Set("dir", q.Dir)
	}
	if q.Page > 1 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.PerPage > 0 {
		v.Set("per_page", strconv.Itoa(q.PerPage))
	}
	set("open", q.Open)
	return v
}

func (q incidentsQuery) Href() string { return pathWithQuery("/incidents", q.Values()) }

// ExportHref downloads every matching record; page and expansion are moot.
func (q incidentsQuery) ExportHref() string {
	v := q.With(func(n *incidentsQuery) { n.Page, n.PerPage, n.Open, n.Sort = 1, 0, "", "" }).Values()
	v.Del("view")
	return pathWithQuery("/incidents/export.csv", v)
}

func pathWithQuery(path string, v url.Values) string {
	if enc := v.Encode(); enc != "" {
		return path + "?" + enc
	}
	return path
}

// reset returns to the first page with nothing expanded, for any link that
// changes the result set.
func (q incidentsQuery) reset(change func(*incidentsQuery)) string {
	return q.With(func(n *incidentsQuery) {
		n.Page, n.Open = 1, ""
		change(n)
	}).Href()
}

// ViewHref switches view, keeping filters but not the view-specific sort.
func (q incidentsQuery) ViewHref(view string) string {
	return q.reset(func(n *incidentsQuery) { n.View, n.Sort, n.Dir = view, "", "" })
}

// MetricHref applies a summary metric: its status and severity, with
// recurrence cleared, because the metric counts ignore recurrence. Scope,
// search, namespace, classification and resource filters are kept.
func (q incidentsQuery) MetricHref(status, severity string) string {
	return q.reset(func(n *incidentsQuery) {
		n.Status, n.Severity, n.Recurring = status, severity, false
	})
}

// MetricCurrent reports whether the summary metric is the applied filter.
func (q incidentsQuery) MetricCurrent(status, severity string) bool {
	return q.Status == status && q.Severity == severity && !q.Recurring
}

func (q incidentsQuery) RecurringHref(on bool) string {
	return q.reset(func(n *incidentsQuery) { n.Recurring = on })
}

func (q incidentsQuery) ClearHref() string {
	return incidentsQuery{AllScope: q.AllScope, Cluster: q.Cluster, View: q.View,
		Status: store.RegistryStatusOpen, Page: 1, PerPage: q.PerPage}.Href()
}

func (q incidentsQuery) PageHref(page int) string {
	return q.With(func(n *incidentsQuery) { n.Page, n.Open = page, "" }).Href()
}

// SizeHref changes the page size, returning to the first page.
func (q incidentsQuery) SizeHref(size int) string {
	return q.reset(func(n *incidentsQuery) { n.PerPage = size })
}

// PageSize is the effective page size: the chosen one or the view's default.
func (q incidentsQuery) PageSize() int {
	switch {
	case q.PerPage > 0:
		return q.PerPage
	case q.View == incidentViewIncident:
		return incidentRecordPage
	default:
		return incidentGroupPage
	}
}

// SortHref toggles direction on the active column, otherwise applies the
// column's natural direction, always returning to the first page.
func (q incidentsQuery) SortHref(key string) string {
	natural := q.sorts()[key]
	return q.reset(func(n *incidentsQuery) {
		if n.Sort == key && n.Dir == natural {
			n.Dir = map[string]string{"asc": "desc", "desc": "asc"}[natural]
		} else {
			n.Sort, n.Dir = key, natural
		}
	})
}

// SortState is the aria-sort value for a column header.
func (q incidentsQuery) SortState(key string) string {
	switch {
	case q.Sort != key:
		return "none"
	case q.Dir == "desc":
		return "descending"
	default:
		return "ascending"
	}
}

// registry converts the state into a store query for the given clusters.
func (q incidentsQuery) registry(clusters []string) store.RegistryQuery {
	return store.RegistryQuery{
		Clusters: clusters, Text: q.Search, Namespace: q.Namespace, IssueType: q.IssueType,
		Severity: q.Severity, Status: q.Status, Recurring: q.Recurring, Scope: q.Resource,
		Sort: q.Sort, Desc: q.Dir == "desc", Page: q.Page, PerPage: q.PageSize(),
	}
}
