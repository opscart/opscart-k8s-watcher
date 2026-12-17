package main

import (
	"encoding/csv"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// incidentExportHeader is the CSV contract: one row per incident record.
// It deliberately carries no logs, details JSON, AI content or database ids.
var incidentExportHeader = []string{
	"Cluster", "Namespace", "Resource Kind", "Workload", "Focus Pod", "Finding", "Severity",
	"Status", "First Detected", "Last Seen", "Reopen Count", "Recorded Restarts",
	"Data Freshness", "Exported At",
}

const exportTimeFormat = "2006-01-02T15:04:05Z"

// handleIncidentsExport writes every record matching the page's filters,
// not only the visible page. Batches come from keyset-paginated queries,
// so memory stays bounded and the database is not held while writing.
func (srv *server) handleIncidentsExport(w http.ResponseWriter, r *http.Request) {
	q, clusters, err := srv.incidentScope(r)
	if err != nil {
		http.Error(w, "unknown cluster or scope", http.StatusBadRequest)
		return
	}
	reg, ok := srv.db.(store.IncidentRegistry)
	if !ok {
		http.Error(w, "incident history is not available: persistence is disabled",
			http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	freshness := srv.incidentFreshness(clusters, now)
	exportedAt := now.UTC().Format(exportTimeFormat)

	out := csv.NewWriter(w)
	started := false
	start := func() {
		started = true
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+exportFilename(q, now)+`"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = out.Write(incidentExportHeader)
	}
	err = reg.ExportRegistry(q.registry(clusters), func(rows []store.RegistryIncident) error {
		if !started {
			start()
		}
		for _, inc := range rows {
			if err := out.Write(exportRecord(inc, freshness[inc.Cluster], exportedAt)); err != nil {
				return err
			}
		}
		out.Flush()
		return out.Error()
	})
	switch {
	case err != nil && !started:
		log.Printf("incidents export: %v", err)
		http.Error(w, "incident history could not be read", http.StatusInternalServerError)
	case err != nil:
		// Headers are sent; abort the connection so a partial file is
		// never mistaken for a complete export.
		log.Printf("incidents export interrupted: %v", err)
		panic(http.ErrAbortHandler)
	default:
		if !started {
			start() // a genuine empty result: header row only
		}
		out.Flush()
	}
}

func exportRecord(inc store.RegistryIncident, freshness, exportedAt string) []string {
	_, name := store.SplitGroupKey(inc.GroupKey)
	focus := ""
	switch inc.Scope {
	case store.ScopeNamespace:
		name = inc.Namespace
	case store.ScopeWorkload:
		focus = inc.Resource
	}
	status, _ := incidentStatus(inc)
	restarts := ""
	if inc.RestartCount > 0 || store.RestartTrendApplies(inc.IssueType) {
		restarts = strconv.Itoa(inc.RestartCount)
	}
	return []string{
		safeCell(inc.Cluster), safeCell(inc.Namespace), scopeLabel(inc.Scope), safeCell(name),
		safeCell(focus), safeCell(issueTypeLabel(inc.IssueType)), safeCell(inc.Severity), status,
		exportTime(inc.FirstSeen), exportTime(inc.LastSeen), strconv.Itoa(inc.ReopenCount),
		restarts, safeCell(freshness), exportedAt,
	}
}

func exportTime(t time.Time) string {
	if t.IsZero() || t.Unix() <= 0 {
		return ""
	}
	return t.UTC().Format(exportTimeFormat)
}

// safeCell neutralizes spreadsheet formula injection: a value a spreadsheet
// could evaluate is prefixed with an apostrophe so it is shown as text.
// encoding/csv handles quoting of commas, quotes and newlines.
func safeCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n', '|':
		return "'" + v
	}
	return v
}

// incidentFreshness labels each cluster's data currency for the export.
func (srv *server) incidentFreshness(clusters []string, now time.Time) map[string]string {
	out := make(map[string]string, len(clusters))
	for _, ctx := range clusters {
		av := srv.getState(ctx).availability(now)
		label := av.State
		if av.State == availReporting {
			label = "Current"
		}
		if av.LastScan.IsZero() {
			label += "; no successful scan"
		} else {
			label += "; last scan " + av.LastScan.UTC().Format(exportTimeFormat)
		}
		if av.State != availReporting {
			label += "; retained history"
		}
		if av.Reason != "" {
			label += "; " + av.Reason
		}
		out[ctx] = label
	}
	return out
}

// exportFilename names the scope and time without user-controlled
// characters beyond a conservative set.
func exportFilename(q incidentsQuery, now time.Time) string {
	scope := "all-clusters"
	if !q.AllScope {
		scope = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
				return r
			}
			return '_'
		}, displayName(q.Cluster))
	}
	return "opscart-incidents-" + scope + "-" + now.UTC().Format("20060102T150405Z") + ".csv"
}
