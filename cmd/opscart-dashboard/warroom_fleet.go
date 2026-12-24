package main

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

// Fleet War Room uses an explicit scope parameter so a configured context
// named "all" retains its ordinary, single-cluster meaning.
func (srv *server) handleAllWarRoomPage(w http.ResponseWriter, r *http.Request) {
	if !srv.validFleetWarRoomQuery(r.URL.Query()) {
		http.Error(w, "invalid War Room filter", http.StatusBadRequest)
		return
	}
	if canonical, changed := canonicalWarRoomQuery(r.URL.Query()); changed {
		http.Redirect(w, r, "/warroom?"+canonical.Encode(), http.StatusSeeOther)
		return
	}
	now := time.Now()
	aiEnabled := srv.aiProvider != nil && srv.aiRuntime != nil && srv.aiRuntime.cache != nil
	issues := make([]warRoomIssue, 0)
	scans := make(map[string]*clusterScan, len(srv.clusterList))
	rows := make([]fleetRow, 0, len(srv.clusterList))
	reporting, live, high, critical := 0, 0, 0, 0
	for _, ctx := range srv.clusterList {
		state := srv.getState(ctx)
		state.mu.RLock()
		scan := state.scan
		state.mu.RUnlock()
		av := state.availability(now)
		row := fleetRow{Name: displayName(ctx), Status: av.State, Reason: av.Reason, LastScan: "—"}
		if !av.LastScan.IsZero() {
			row.LastScan = av.LastScan.UTC().Format("2006-01-02 15:04 UTC")
		}
		rows = append(rows, row)
		if av.State != availReporting || scan == nil {
			continue // last-known evidence is excluded from current counts and rows
		}
		reporting++
		scans[ctx] = scan
		clusterIssues := collectWarRoomIssuesWithStore(scan, 0, srv.db, ctx)
		for i := range clusterIssues {
			issue := &clusterIssues[i]
			issue.Cluster = ctx
			issue.Order = i
			issue.AllScope = true
			issue.KubectlContext = srv.kubectlContexts[ctx]
			issue.AIConfigured = aiEnabled
			enrichWarRoomIdentity(issue, scan)
			if !issue.IsNode {
				live++
				if issue.Severity == "critical" {
					critical++
				}
				if issue.Severity == "high" {
					high++
				}
			}
		}
		for _, node := range scan.nodeHealth {
			if severity, ok := models.NodeConditionSeverity(node.ConditionType); ok {
				live++
				if severity == "critical" {
					critical++
				}
				if severity == "high" {
					high++
				}
			}
		}
		enrichWarRoomIncidentFirstSeen(clusterIssues, scan, srv.db, ctx)
		issues = append(issues, clusterIssues...)
	}
	sort.Slice(issues, func(i, j int) bool {
		a, b := &issues[i], &issues[j]
		if severityRank(a.Severity) != severityRank(b.Severity) {
			return severityRank(a.Severity) < severityRank(b.Severity)
		}
		if a.RestartCount != b.RestartCount {
			return a.RestartCount > b.RestartCount
		}
		return lessFleetIssue(a, b)
	})
	coverage := fmt.Sprintf("%d clusters · %d reporting", len(srv.clusterList), reporting)
	if reporting < len(srv.clusterList) {
		coverage += fmt.Sprintf(" · %d not reporting", len(srv.clusterList)-reporting)
	}
	if reporting == 0 {
		coverage += " · Current findings unavailable"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, renderWarRoomIssues(issues, nil, scans, "", srv.clusterList, r.URL.Query(), true, coverage, rows, live, high, critical))
}

func (srv *server) validFleetWarRoomQuery(q url.Values) bool {
	allowed := map[string]bool{"scope": true, "origin": true, "ns": true, "q": true, "severity": true, "type": true, "limit": true, "order": true, "tab": true, "page": true}
	for key, values := range q {
		if !allowed[key] || len(values) != 1 {
			return false
		}
	}
	return q.Get("scope") == "all" && !q.Has("cluster") && (q.Get("origin") == "" || containsCluster(srv.clusterList, q.Get("origin")))
}

func containsCluster(clusters []string, target string) bool {
	for _, cluster := range clusters {
		if cluster == target {
			return true
		}
	}
	return false
}

// validClusterWarRoomQuery is the single-cluster counterpart, used for return
// destinations. A missing cluster means the default one, as on the page.
func (srv *server) validClusterWarRoomQuery(q url.Values) bool {
	allowed := map[string]bool{"cluster": true, "q": true, "severity": true, "type": true, "limit": true, "tab": true, "page": true}
	for key, values := range q {
		if !allowed[key] || len(values) != 1 {
			return false
		}
	}
	cluster := q.Get("cluster")
	return cluster == "" || cluster == displayName("") || containsCluster(srv.clusterList, cluster)
}

// A return destination is accepted only for this dashboard's War Room route,
// for All Clusters or one configured cluster. Reconstructing it also applies
// the page's own parameter bounds.
func (srv *server) warRoomReturn(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.Path != "/warroom" || u.Fragment != "" {
		return ""
	}
	q := u.Query()
	if q.Has("scope") {
		if len(srv.clusterList) < 2 || !srv.validFleetWarRoomQuery(q) {
			return ""
		}
	} else if !srv.validClusterWarRoomQuery(q) {
		return ""
	}
	canonical, _ := canonicalWarRoomQuery(q)
	if len(canonical) == 0 {
		return ""
	}
	return "/warroom?" + canonical.Encode()
}

func withInvestigationReturn(tabs investigationTabs, returnURL string) investigationTabs {
	if tabs.EvidenceTabHref != "" {
		tabs.EvidenceTabHref = withWarRoomReturn(tabs.EvidenceTabHref, returnURL)
	}
	if tabs.AITabHref != "" {
		tabs.AITabHref = withWarRoomReturn(tabs.AITabHref, returnURL)
	}
	return tabs
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

func lessFleetIssue(a, b *warRoomIssue) bool {
	for _, field := range [7][2]string{{a.Cluster, b.Cluster}, {a.Namespace, b.Namespace}, {a.WorkloadKind, b.WorkloadKind}, {a.WorkloadName, b.WorkloadName}, {a.Resource, b.Resource}, {a.Type, b.Type}, {a.Container, b.Container}} {
		if field[0] != field[1] {
			return field[0] < field[1]
		}
	}
	return a.Order < b.Order
}

func filterFleetWarRoomIssues(issues []warRoomIssue, cluster, namespace string) []warRoomIssue {
	if cluster == "" && namespace == "" {
		return issues
	}
	count := 0
	for _, issue := range issues {
		if (cluster == "" || issue.Cluster == cluster) && (namespace == "" || issue.Namespace == namespace) {
			count++
		}
	}
	filtered := make([]warRoomIssue, 0, count)
	for _, issue := range issues {
		if (cluster == "" || issue.Cluster == cluster) && (namespace == "" || issue.Namespace == namespace) {
			filtered = append(filtered, issue)
		}
	}
	return filtered
}

func filterFleetWarRoomIssuesWithQuery(issues []warRoomIssue, query, severity, issueType, cluster, namespace string) []warRoomIssue {
	if query == "" && severity == "" && issueType == "" && cluster == "" && namespace == "" {
		return issues
	}
	needle := strings.ToLower(query)
	count := 0
	for _, issue := range issues {
		if (cluster == "" || issue.Cluster == cluster) && (namespace == "" || issue.Namespace == namespace) && warRoomIssueMatches(issue, needle, severity, issueType) {
			count++
		}
	}
	filtered := make([]warRoomIssue, 0, count)
	for _, issue := range issues {
		if (cluster == "" || issue.Cluster == cluster) && (namespace == "" || issue.Namespace == namespace) && warRoomIssueMatches(issue, needle, severity, issueType) {
			filtered = append(filtered, issue)
		}
	}
	return filtered
}

func fleetClusterOptions(clusters []string) []warRoomFilterOption {
	options := make([]warRoomFilterOption, 0, len(clusters))
	for _, cluster := range clusters {
		options = append(options, warRoomFilterOption{cluster, displayName(cluster)})
	}
	return options
}

func fleetNamespaceOptions(issues []warRoomIssue, cluster string) []warRoomFilterOption {
	names := make(map[string]bool)
	for _, issue := range issues {
		if issue.Namespace != "" && (cluster == "" || cluster == issue.Cluster) {
			names[issue.Namespace] = true
		}
	}
	options := make([]warRoomFilterOption, 0, len(names))
	for name := range names {
		options = append(options, warRoomFilterOption{name, name})
	}
	sort.Slice(options, func(i, j int) bool { return options[i].Value < options[j].Value })
	return options
}

func withFleetWarRoomQuery(query, severity, issueType, cluster, namespace string, limit int, order string) string {
	values := url.Values{"scope": {"all"}}
	for key, value := range map[string]string{"q": query, "severity": severity, "type": issueType, "origin": cluster, "ns": namespace} {
		if value != "" {
			values.Set(key, value)
		}
	}
	if limit != defaultRoomLimit(true) {
		values.Set("limit", fmt.Sprint(limit))
	}
	if order == roomOrderPriority {
		values.Set("order", order)
	}
	return "/warroom?" + values.Encode()
}
