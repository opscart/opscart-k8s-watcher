package main

import (
	"bytes"
	"html/template"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const reviewVisibleNamespaces = 6

type resourceEfficiencyPage struct {
	sidebarData
	Model                                   reviewModel
	ExportHref, NamespaceHref, WorkloadHref string
	VisibleNamespaces                       []reviewBreakdown
	MoreNamespaces                          int
}

var resourceEfficiencyTemplate = sync.OnceValue(func() *template.Template {
	funcs := template.FuncMap{"sub": func(a, b int) int { return a - b }, "plural": reviewPlural}
	return template.Must(template.New("waste.html").Funcs(funcs).
		ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/waste.html"))
})

// reviewView is one cluster's Resource Efficiency evidence for one request.
type reviewView struct {
	Ctx   string
	Model reviewModel
	Scan  *clusterScan
}

func (srv *server) reviewEvidence(w http.ResponseWriter, r *http.Request) (reviewView, bool) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()
	if scan == nil {
		if err := state.refresh(srv.clusterList); err != nil {
			srv.writeUnavailable(w, r, ctx)
			return reviewView{}, false
		}
		state.mu.RLock()
		scan = state.scan
		state.mu.RUnlock()
	}
	if scan == nil {
		srv.writeUnavailable(w, r, ctx)
		return reviewView{}, false
	}
	now := time.Now()
	m := buildReviewModel(ctx, srv.kubectlContexts[ctx], scan.wasteAudit, state.availability(now).State, now)
	return reviewView{Ctx: ctx, Model: m, Scan: scan}, true
}

// liveCriticalCount is the War Room badge shared by every page. Only a
// Reporting cluster has live findings; a stale scan's retained findings are
// not presented as current critical issues.
func liveCriticalCount(view reviewView) int {
	if view.Model.Status != availReporting {
		return 0
	}
	return countCriticalIssues(view.Scan)
}

func (srv *server) handleWastePage(w http.ResponseWriter, r *http.Request) {
	view, ok := srv.reviewEvidence(w, r)
	if !ok {
		return
	}
	ctx, m := view.Ctx, view.Model
	q := "?" + url.Values{"cluster": {ctx}}.Encode()
	data := resourceEfficiencyPage{Model: m, ExportHref: "/api/resource-efficiency/export" + q,
		NamespaceHref: "/namespaces" + q, WorkloadHref: "/infrastructure" + q,
		sidebarData: sidebarData{ActivePage: "waste", ClusterName: displayName(ctx),
			Clusters: convertToSidebarClusters(srv.clusterList, ctx, "/waste"), CriticalCount: liveCriticalCount(view),
			DashHref: "/" + q, WrHref: "/warroom" + q, CostsHref: "/costs" + q, InfraHref: "/infrastructure" + q,
			NsHref: "/namespaces" + q, OptHref: "/node-optimization" + q, WasteHref: "/waste" + q,
			SecurityHref: "/security" + q, IncidentsHref: "/incidents" + q,
			DiagnosticsHref: "/settings/diagnostics" + q, SettingsHref: "/settings" + q}}
	data.VisibleNamespaces = m.Namespaces
	if len(m.Namespaces) > reviewVisibleNamespaces {
		data.VisibleNamespaces = m.Namespaces[:reviewVisibleNamespaces]
		data.MoreNamespaces = len(m.Namespaces) - reviewVisibleNamespaces
	}
	var buf bytes.Buffer
	if err := resourceEfficiencyTemplate().Execute(&buf, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}
