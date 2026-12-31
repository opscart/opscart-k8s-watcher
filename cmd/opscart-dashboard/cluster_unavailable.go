package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type unavailablePageData struct {
	sidebarData
	State, Reason, FleetHref string
}

var unavailableTemplate = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("unavailable.html").ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/unavailable.html"))
})

// writeUnavailable answers a request for a cluster that has no successful
// scan yet. Browsers get a friendly page that keeps cluster switching
// available; API and POST callers get a JSON 503. Neither contains a raw
// error: only the sanitized availability category is shown.
func (srv *server) writeUnavailable(w http.ResponseWriter, r *http.Request, ctx string) {
	av := srv.getState(ctx).availability(time.Now())
	w.Header().Set("Retry-After", "20")
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/api/") || r.Method != http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "cluster unavailable", "cluster": displayName(ctx), "availability": av.State, "reason": av.Reason,
		})
		return
	}

	q := "?" + url.Values{"cluster": {ctx}}.Encode()
	data := unavailablePageData{State: av.State, Reason: av.Reason, sidebarData: sidebarData{
		ActivePage: "unavailable", ClusterName: displayName(ctx),
		Clusters: convertToSidebarClusters(srv.clusterList, ctx, "/"),
		DashHref: "/" + q, WrHref: "/warroom" + q, IncidentsHref: "/incidents" + q, InfraHref: "/infrastructure" + q,
		NsHref: "/namespaces" + q, OptHref: "/node-optimization" + q, WasteHref: "/waste" + q,
		SecurityHref: "/security" + q, DiagnosticsHref: "/settings/diagnostics" + q, SettingsHref: "/settings" + q,
	}}
	if len(srv.clusterList) > 1 {
		data.FleetHref = "/fleet"
	}
	var buf bytes.Buffer
	if err := unavailableTemplate().Execute(&buf, data); err != nil {
		http.Error(w, "cluster unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write(buf.Bytes())
}

// isFleetRequest reports whether r is served by the fleet overview rather
// than by one cluster's page.
func (srv *server) isFleetRequest(r *http.Request) bool {
	return r.URL.Path == "/fleet" ||
		(r.URL.Path == "/" && len(srv.clusterList) > 1 && !r.URL.Query().Has("cluster"))
}

// isCompareRequest reports whether r is served by the workload comparison,
// which reads two chosen clusters and reports each one's state itself.
func isCompareRequest(r *http.Request) bool {
	return r.URL.Path == comparePath || strings.HasPrefix(r.URL.Path, comparePath+"/") || r.URL.Path == compareNamespacesPath
}

// withStaleNotice marks responses built from a cluster whose last successful
// scan is older than staleAfter, or whose acquisition is failing, so
// previously collected data is never mistaken for current evidence. HTML
// pages get a prominent notice with the last successful scan time; API
// responses keep their body and gain headers. Reporting clusters pass
// through untouched, without buffering.
func (srv *server) withStaleNotice(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || srv.isFleetRequest(r) || (r.URL.Path == "/warroom" && r.URL.Query().Get("scope") == "all") || srv.isAggregatedNodesRequest(r) ||
			srv.isAggregatedIncidentsRequest(r) || strings.HasPrefix(r.URL.Path, "/static/") || isCompareRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		av := srv.getState(srv.activeCtx(r)).availability(time.Now())
		if av.State != availStale {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-OpsCart-Data-Status", "stale")
		if !av.LastScan.IsZero() {
			w.Header().Set("X-OpsCart-Last-Scan", av.LastScan.UTC().Format(time.RFC3339))
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		capture := &bufferedResponse{ResponseWriter: w}
		next.ServeHTTP(capture, r)
		capture.flush(staleNoticeHTML(av, time.Now()))
	})
}

func staleNoticeHTML(av clusterAvailability, now time.Time) string {
	when := "no successful scan time is recorded"
	if !av.LastScan.IsZero() {
		when = fmt.Sprintf("the last successful scan was %s UTC (%s ago)",
			av.LastScan.UTC().Format("2006-01-02 15:04:05"), now.Sub(av.LastScan).Round(time.Second))
	}
	reason := ""
	if av.Reason != "" {
		reason = " Reason: " + html.EscapeString(av.Reason) + "."
	}
	return `<div class="cluster-banner" role="alert" data-availability="Stale"><strong>Stale data.</strong> ` +
		`This cluster is not currently reporting; ` + html.EscapeString(when) + `.` + reason +
		` Everything below is previously collected data, not newly collected evidence.</div>`
}

// bufferedResponse holds a handler's response so a notice can be inserted
// into HTML pages; anything else is passed through unchanged.
type bufferedResponse struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

var mainOpenTag = regexp.MustCompile(`<main[^>]*>`)

func (b *bufferedResponse) flush(notice string) {
	status := b.status
	if status == 0 {
		status = http.StatusOK
	}
	body := b.body.Bytes()
	// A page that already explains its own unavailable data (the retained
	// investigation view) carries that context itself; a second banner would
	// only repeat it.
	if status == http.StatusOK && strings.HasPrefix(b.Header().Get("Content-Type"), "text/html") &&
		!bytes.Contains(body, []byte(`data-live-unavailable="true"`)) {
		if loc := mainOpenTag.FindIndex(body); loc != nil {
			body = append(append(append([]byte(nil), body[:loc[1]]...), notice...), body[loc[1]:]...)
		}
	}
	b.Header().Del("Content-Length")
	b.Header().Set("Content-Length", strconv.Itoa(len(body)))
	b.ResponseWriter.WriteHeader(status)
	_, _ = b.ResponseWriter.Write(body)
}
