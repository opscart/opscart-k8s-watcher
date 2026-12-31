package main

import (
	"bytes"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

var comparePageTemplate = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("compare.html").Funcs(template.FuncMap{"breaks": breakable}).ParseFS(templateFS,
		"templates/base.html", "templates/sidebar.html", "templates/pager.html",
		"templates/compare.html", "templates/compare_table.html"))
})

type compareOption struct {
	Value, Label string
	Selected     bool
}

type compareSide struct {
	Title, ClusterParam, NamespaceParam string
	Clusters, Namespaces                []compareOption
	Availability, Note                  string
}

type compareTile struct {
	Label, Status, Href string
	Count               int
	Current             bool
}

type compareNotice struct {
	Title, Text string
}

type comparePageData struct {
	sidebarData
	Query compareQuery
	Sides []compareSide
	// Error explains why there is no result; Identical that both sides name
	// one namespace.
	Error     string
	Identical bool

	// The fields below are set only with a result.
	HasResult                  bool
	ComparedAt, PolicyVersion  string
	RefHeading, TgtHeading     string
	RefContext, TgtContext     string
	Tiles                      []compareTile
	PartialChanged             int
	Notices                    []compareNotice
	Changed                    bool // the result is not the one Rev names
	Rows                       []compareRow
	Pager                      pager
	Total, Matching            int
	HiddenEvidence             int // rows "Differences only" hides for lack of evidence
	EmptyText                  string
	Kinds, Statuses, Healths   []compareOption
	Fields, Sorts              []compareOption
	RefreshHref, CSVHref       string
	XLSXHref, ClearFiltersHref string
	ShowDiffEvidenceHref       string
}

func (srv *server) handleComparePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "use GET "+comparePath, http.StatusMethodNotAllowed)
		return
	}
	q, err := srv.parseCompareQuery(r.URL.Query())
	status := http.StatusOK
	if err != nil {
		q = compareQuery{Sort: compareSortStatus, Page: 1, Size: compareDefaultSize}
		status = http.StatusBadRequest
	}

	// Before a comparison is chosen, the cluster being viewed is preselected
	// as the reference. It is shown, and nothing is compared with it. The
	// selection never changes which cluster is being viewed.
	viewed := srv.activeCtx(r)
	selected := q.compareSelection
	if selected.RefCluster == "" && err == nil {
		selected.RefCluster = displayName(viewed)
		if len(srv.clusterList) == 1 {
			selected.TgtCluster = displayName(viewed)
		}
	}

	data := comparePageData{
		sidebarData: sidebarDataFor("compare", viewed, displayName(viewed), srv.clusterList, 0),
		Query:       q,
		Sides:       srv.compareSides(selected),
	}
	switch {
	case err != nil:
		data.Error = "This comparison link is not valid: " + err.Error() + ". Choose both sides again."
	case q.identical():
		data.Identical = true
	case q.complete():
		result, containers, err := srv.runComparison(q.compareSelection)
		if err != nil {
			log.Printf("compare: %v", err)
			status = http.StatusInternalServerError
			data.Error = "The comparison failed. Select Refresh; if it fails again, check the dashboard log."
			break
		}
		data.fill(result, buildCompareView(result, containers), q)
	}

	var buf bytes.Buffer
	if err := comparePageTemplate().Execute(&buf, data); err != nil {
		log.Printf("compare template: %v", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (srv *server) compareSides(s compareSelection) []compareSide {
	side := func(title, prefix, cluster, namespace string) compareSide {
		out := compareSide{Title: title, ClusterParam: prefix + "_cluster", NamespaceParam: prefix + "_ns"}
		for _, ctx := range srv.clusterList {
			name := displayName(ctx)
			out.Clusters = append(out.Clusters, compareOption{Value: name, Label: name, Selected: name == cluster})
		}
		ctx, ok := srv.compareCluster(cluster)
		if !ok {
			return out
		}
		inventory := srv.compareNamespaces(ctx)
		out.Availability, out.Note = inventory.Availability, inventory.Note
		// A namespace the cluster does not list stays selected and says so.
		if namespace != "" && !slices.Contains(inventory.Namespaces, namespace) {
			out.Namespaces = append(out.Namespaces,
				compareOption{Value: namespace, Label: namespace + " (not listed)", Selected: true})
		}
		for _, ns := range inventory.Namespaces {
			out.Namespaces = append(out.Namespaces, compareOption{Value: ns, Label: ns, Selected: ns == namespace})
		}
		return out
	}
	return []compareSide{
		side("Reference", "ref", s.RefCluster, s.RefNamespace),
		side("Target", "tgt", s.TgtCluster, s.TgtNamespace),
	}
}

func (d *comparePageData) fill(result *compare.Result, view compareView, q compareQuery) {
	d.HasResult = true
	d.ComparedAt = time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	d.PolicyVersion = string(result.Policy)
	d.RefHeading, d.TgtHeading, d.RefContext, d.TgtContext = compareHeadings(q.compareSelection)
	d.Notices = compareNotices(result)
	d.Changed = q.Rev != "" && q.Rev != view.Revision
	q.Rev, q.HealthRev = view.Revision, ""
	d.Query = q

	filtered := filterCompareRows(view.Rows, q.Filter, q.Sort)
	d.Total, d.Matching = len(view.Rows), len(filtered)
	link := func(change func(*compareQuery)) string {
		next := q
		next.Page = 1
		change(&next)
		return next.href(comparePath)
	}
	d.Pager = newPager(len(filtered), q.Page, q.Size,
		func(page int) string { return link(func(n *compareQuery) { n.Page = page }) },
		func(size int) string { return link(func(n *compareQuery) { n.Size = size }) })
	d.Pager.Noun, d.Pager.Label, d.Pager.Filtered = "workload", "Comparison pages", q.Filter.active()
	d.Pager.Sizes = nil
	for _, n := range compareSizes {
		d.Pager.Sizes = append(d.Pager.Sizes, pageNumber{N: n, Current: n == q.Size,
			Href: link(func(next *compareQuery) { next.Size = n })})
	}
	d.Query.Page = d.Pager.Page
	if len(filtered) > 0 {
		d.Rows = filtered[d.Pager.From-1 : d.Pager.To]
	}

	d.fillTiles(view.Rows, link, q.Filter)
	d.fillFilterOptions(view.Rows, q)
	if q.Filter.DiffOnly {
		for _, r := range view.Rows {
			if r.Status == statusIncomplete || r.Status == statusNotComparable {
				d.HiddenEvidence++
			}
		}
		d.ShowDiffEvidenceHref = link(func(n *compareQuery) { n.Filter.DiffOnly = false })
	}
	if d.Total == 0 {
		d.EmptyText = emptyComparisonText(result)
	}

	current := d.Query
	current.HealthRev = compareHealthRevision(q.Filter, filtered)
	d.CSVHref, d.XLSXHref = current.href(compareCSVPath), current.href(compareXLSXPath)
	current.Rev, current.HealthRev = "", ""
	d.RefreshHref = current.href(comparePath)
	d.ClearFiltersHref = link(func(n *compareQuery) { n.Filter = compareFilter{} })
}

func (d *comparePageData) fillTiles(rows []compareRow, link func(func(*compareQuery)) string, filter compareFilter) {
	counts := map[compareStatus]int{}
	for _, r := range rows {
		counts[r.Status]++
		if r.Status == statusChanged && r.Partial {
			d.PartialChanged++
		}
	}
	tile := func(label string, status compareStatus, count int) {
		d.Tiles = append(d.Tiles, compareTile{Label: label, Status: string(status), Count: count,
			Current: filter.Status == string(status) && !filter.DiffOnly,
			Href:    link(func(n *compareQuery) { n.Filter.Status, n.Filter.DiffOnly = string(status), false })})
	}
	tile("Total workloads", "", len(rows))
	for _, status := range []compareStatus{statusUnchanged, statusChanged, statusReferenceOnly,
		statusTargetOnly, statusIncomplete, statusNotComparable} {
		if status != statusNotComparable || counts[status] > 0 {
			tile(status.Label(), status, counts[status])
		}
	}
}

func (d *comparePageData) fillFilterOptions(rows []compareRow, q compareQuery) {
	option := func(value, label, current string) compareOption {
		return compareOption{Value: value, Label: label, Selected: value == current}
	}
	for _, k := range compare.Kinds() {
		d.Kinds = append(d.Kinds, option(string(k), string(k), q.Filter.Kind))
	}
	for _, s := range compareStatuses {
		d.Statuses = append(d.Statuses, option(string(s), s.Label(), q.Filter.Status))
	}
	for _, h := range []struct{ value, label string }{
		{string(compare.HealthSame), "Health agrees"},
		{string(compare.HealthDifferent), "Health differs"},
		{string(compare.HealthUnknown), "Health unknown"},
	} {
		d.Healths = append(d.Healths, option(h.value, h.label, q.Filter.Health))
	}
	// The changed fields this result has, plus the one filtered by.
	labels := map[compare.FieldID]string{}
	for _, r := range rows {
		for _, diff := range r.Differences {
			labels[diff.ID] = compareFieldLabel(diff.ID, "")
		}
	}
	if id := compare.FieldID(q.Filter.Field); id != "" {
		labels[id] = compareFieldLabel(id, "")
	}
	for _, rule := range compare.Fields() {
		if label, ok := labels[rule.ID]; ok {
			d.Fields = append(d.Fields, option(string(rule.ID), label, q.Filter.Field))
		}
	}
	for _, s := range []struct{ value, label string }{
		{compareSortStatus, "Differences first"}, {compareSortName, "Name"}, {compareSortKind, "Kind"},
	} {
		d.Sorts = append(d.Sorts, option(s.value, s.label, q.Sort))
	}
}

// compareHeadings names the two value columns by what tells the sides apart,
// with the rest as context.
func compareHeadings(s compareSelection) (ref, tgt, refContext, tgtContext string) {
	switch {
	case s.RefCluster == s.TgtCluster:
		return s.RefNamespace, s.TgtNamespace, s.RefCluster, s.TgtCluster
	case s.RefNamespace == s.TgtNamespace:
		return s.RefCluster, s.TgtCluster, s.RefNamespace, s.TgtNamespace
	}
	return s.RefCluster + " / " + s.RefNamespace, s.TgtCluster + " / " + s.TgtNamespace, "reference", "target"
}

// compareNotices says what limits the result, side by side, before any row.
func compareNotices(result *compare.Result) []compareNotice {
	var out []compareNotice
	scopes := []struct {
		name  string
		scope compare.Scope
	}{{"Reference", result.Reference}, {"Target", result.Target}}
	for _, s := range scopes {
		where := displayName(s.scope.Cluster) + " / " + s.scope.Namespace
		switch {
		case s.scope.NamespaceState == compare.NamespaceNotFound:
			out = append(out, compareNotice{s.name + " namespace not found",
				where + " does not exist. Its workloads are not comparable; none is reported as missing."})
		case s.scope.NamespaceState == compare.NamespaceUnverified:
			out = append(out, compareNotice{s.name + " namespace unverified",
				"The current evidence cannot show whether " + where + " exists. No workload is reported as missing from it."})
		case s.scope.WorkloadCount != nil && *s.scope.WorkloadCount == 0:
			out = append(out, compareNotice{s.name + " namespace is empty",
				where + " exists and holds no Deployment, StatefulSet or DaemonSet."})
		}
	}
	for _, e := range result.Evidence {
		for i, side := range []compare.SideEvidence{e.Reference, e.Target} {
			if string(side.Availability) == "CURRENT" {
				continue
			}
			text := string(e.Resource) + " of " + displayName(scopes[i].scope.Cluster) + " are " +
				availabilityLabel(side.Availability) + "."
			if reason := failureText(side.Failure); reason != "" {
				text += " " + reason + "."
			}
			title := scopes[i].name + " inventory " + availabilityLabel(side.Availability)
			switch {
			case side.Availability == compare.AvailabilityNoSnapshot:
				title = scopes[i].name + " cluster unavailable"
			case failureText(side.Failure) == "Access denied":
				title = scopes[i].name + " access denied"
			}
			out = append(out, compareNotice{title, text + " " + availabilityAdvice(side.Availability, side.Failure)})
		}
	}
	return out
}

// emptyComparisonText explains a result without rows. Only known counts of
// zero mean that there is nothing.
func emptyComparisonText(result *compare.Result) string {
	ref, tgt := result.Reference.WorkloadCount, result.Target.WorkloadCount
	if ref != nil && tgt != nil && *ref == 0 && *tgt == 0 &&
		result.Reference.NamespaceState == compare.NamespaceExists &&
		result.Target.NamespaceState == compare.NamespaceExists {
		return "Both namespaces are empty: neither holds a Deployment, StatefulSet or DaemonSet."
	}
	return "No workload can be shown. This does not mean the namespaces are empty: see the notices above."
}

func (srv *server) handleCompareNamespaces(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	values := r.URL.Query()["cluster"]
	var ctx string
	ok := len(values) == 1
	if ok {
		ctx, ok = srv.compareCluster(values[0])
	}
	if r.Method != http.MethodGet || !ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unknown cluster"})
		return
	}
	_ = json.NewEncoder(w).Encode(srv.compareNamespaces(ctx))
}

// compareReloadHref links to the same selection without the reviewed
// revision.
func compareReloadHref(values url.Values) string {
	values.Del("rev")
	values.Del("hrev")
	values.Del("page")
	return comparePath + "?" + values.Encode()
}
