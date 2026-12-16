package main

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

type fleetRow struct {
	Name, Href, Status, LastScan string
	Critical, High               int
	Reporting                    bool
	History                      [24]*int
}

type workloadMatch struct{ Label, Href, Cluster string }

type fleetPage struct {
	sidebarData
	Rows           []fleetRow
	Matches        []workloadMatch
	Query, Updated string
	// AsOf is the Unix time the trend window ends at, so the browser labels
	// each hourly bucket with the same bounds FleetHistory used.
	AsOf             int64
	Total, Reporting int
	Counts           map[string]int
	Statuses         []string
	More             bool
}

var fleetTemplate = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("fleet.html").ParseFS(templateFS, "templates/base.html", "templates/sidebar.html", "templates/fleet.html"))
})

func (srv *server) handleFleet(w http.ResponseWriter, r *http.Request) {
	if len(srv.clusterList) < 2 {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	now := time.Now()
	first := srv.clusterList[0]
	q := "?cluster=" + url.QueryEscape(first)
	page := fleetPage{
		sidebarData: sidebarData{ActivePage: "fleet", Clusters: convertToSidebarClusters(srv.clusterList, "\x00", "/"),
			DashHref: "/" + q, WrHref: "/warroom" + q, IncidentsHref: "/incidents" + q, InfraHref: "/infrastructure" + q, NsHref: "/namespaces" + q,
			OptHref: "/node-optimization" + q, WasteHref: "/waste" + q, SecurityHref: "/security" + q, DiagnosticsHref: "/settings/diagnostics" + q, SettingsHref: "/settings" + q},
		AsOf: now.Unix(), Query: strings.TrimSpace(r.URL.Query().Get("q")), Total: len(srv.clusterList), Counts: map[string]int{}, Statuses: []string{"Critical", "Warning", "Healthy", "Stale"},
	}
	var latest time.Time
	for _, ctx := range srv.clusterList {
		state := srv.getState(ctx)
		state.mu.RLock()
		scan, at := state.scan, state.observation.CompletedAt
		state.mu.RUnlock()
		if scan != nil && at.IsZero() && scan.report != nil {
			at = scan.report.Timestamp
		}
		row := fleetSummary(ctx, scan, at, now)
		if at.After(latest) {
			latest = at
		}
		if row.Reporting {
			page.Reporting++
		}
		page.Counts[row.Status]++
		if scan != nil && page.Query != "" {
			page.matchWorkloads(ctx, scan.AllWorkloads)
		}
		if !strings.Contains(strings.ToLower(row.Name), strings.ToLower(page.Query)) {
			continue
		}
		if history, ok := srv.db.(interface {
			FleetHistory(string, time.Time) ([24]*int, error)
		}); ok {
			if samples, err := history.FleetHistory(ctx, now); err == nil {
				row.History = samples
			}
		}
		page.Rows = append(page.Rows, row)
	}
	if !latest.IsZero() {
		page.Updated = latest.UTC().Format("15:04:05 UTC")
	}
	var buf bytes.Buffer
	if err := fleetTemplate().Execute(&buf, page); err != nil {
		http.Error(w, "fleet template error", 500)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

func fleetSummary(ctx string, scan *clusterScan, at, now time.Time) fleetRow {
	row := fleetRow{Name: displayName(ctx), Href: "/?cluster=" + url.QueryEscape(ctx), Status: "Stale", LastScan: "—"}
	if scan == nil || at.IsZero() {
		return row
	}
	age := now.Sub(at)
	row.LastScan = fmt.Sprintf("%s ago", max(age.Round(time.Second), 0))
	if age > 3*dashboardScanInterval {
		return row
	}
	row.Reporting = true
	issues := collectWarRoomIssues(scan, 0)
	row.Critical, _ = tallySnapshotCounts(issues, scan.nodeHealth)
	for _, issue := range issues {
		if issue.Severity == "high" {
			row.High++
		}
	}
	for _, node := range scan.nodeHealth {
		if severity, _ := models.NodeConditionSeverity(node.ConditionType); severity == "high" {
			row.High++
		}
	}
	switch {
	case row.Critical > 0:
		row.Status = "Critical"
	case row.High > 0:
		row.Status = "Warning"
	default:
		row.Status = "Healthy"
	}
	return row
}

func (p *fleetPage) matchWorkloads(cluster string, workloads []models.WorkloadRef) {
	for _, workload := range workloads {
		label := workload.Namespace + "/" + workload.Name
		if !strings.Contains(strings.ToLower(label), strings.ToLower(p.Query)) {
			continue
		}
		if len(p.Matches) >= 100 {
			p.More = true
			return
		}
		query := url.Values{"cluster": {cluster}, "ns": {workload.Namespace}, "q": {workload.Name}}
		p.Matches = append(p.Matches, workloadMatch{label, "/incidents?" + query.Encode(), displayName(cluster)})
	}
}
