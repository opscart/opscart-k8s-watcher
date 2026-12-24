package main

import (
	"fmt"
	"html/template"
	"log"
	"net/url"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

type warRoomPageData struct {
	AllScope           bool
	CountsUnavailable  bool
	Coverage           string
	Availability       []fleetRow
	ClusterOptions     []warRoomFilterOption
	NamespaceOptions   []warRoomFilterOption
	ClusterFilter      string
	NamespaceFilter    string
	CriticalURL        string
	HighURL            string
	ClusterName        string
	ActiveCtx          string
	StatusDesc         string
	DashURL            string
	Queue              roomQueue
	ScannedAtMs        int64
	Sidebar            template.HTML
	TotalIssues        int
	IncidentsHref      string
	ResetURL           string
	Query              string
	Severity           string
	Type               string
	LimitParam         int // page size to resubmit with the filters; 0 for the default
	Turns              bool
	TurnsURL           string
	PriorityURL        string
	FilterActive       bool
	Classifications    []warRoomFilterOption
	ShowingStatus      string
	Briefing           string
	ActiveCritical     int
	AffectedWorkloads  int
	OldestActive       int
	HasOldestActive    bool
	OldestActiveLabel  string
	OldestActiveHref   string
	HighestRestarts    int
	HasHighestRestarts bool
	NamespaceFindings  int
}

type warRoomFilterOption struct {
	Value string
	Label string
}

func renderWarRoomIssues(allIssues []warRoomIssue, scan *clusterScan, scans map[string]*clusterScan, activeCtx string, clusterList []string, query url.Values, allScope bool, coverage string, availability []fleetRow, live, high, critical int) string {
	qText := strings.TrimSpace(query.Get("q"))
	severity := strings.ToLower(strings.TrimSpace(query.Get("severity")))
	issueType := strings.TrimSpace(query.Get("type"))
	limit := parsePageSize(query.Get("limit"), defaultRoomLimit(allScope))
	order := parseRoomOrder(query.Get("order"))
	clusterFilter, namespaceFilter := "", ""
	scopedIssues := allIssues
	countsUnavailable := false
	if allScope {
		clusterFilter, namespaceFilter = query.Get("origin"), query.Get("ns")
		countsUnavailable = len(scans) == 0 || (clusterFilter != "" && scans[clusterFilter] == nil)
		if clusterFilter != "" && scans[clusterFilter] == nil {
			for i, cluster := range clusterList {
				if cluster == clusterFilter {
					coverage = fmt.Sprintf("%s: %s · Current findings unavailable · %s", displayName(cluster), availability[i].Status, coverage)
					break
				}
			}
		}
		if clusterFilter != "" || namespaceFilter != "" {
			scopedIssues = filterFleetWarRoomIssues(allIssues, clusterFilter, namespaceFilter)
			live, high, critical = 0, 0, 0
			for _, issue := range scopedIssues {
				if issue.IsNode {
					continue
				}
				live++
				if issue.Severity == "high" {
					high++
				} else if issue.Severity == "critical" {
					critical++
				}
			}
			if namespaceFilter == "" {
				for cluster, clusterScan := range scans {
					if clusterFilter != "" && clusterFilter != cluster {
						continue
					}
					for _, node := range clusterScan.nodeHealth {
						if severity, ok := models.NodeConditionSeverity(node.ConditionType); ok {
							live++
							if severity == "high" {
								high++
							} else if severity == "critical" {
								critical++
							}
						}
					}
				}
			}
		}
	}
	// baseFor links to the current filters with another page size or order,
	// always on the first page.
	baseFor := func(size int, order string) string {
		if allScope {
			return withFleetWarRoomQuery(qText, severity, issueType, clusterFilter, namespaceFilter, size, order)
		}
		return withWarRoomQuery("/warroom", activeCtx, qText, severity, issueType, size)
	}
	base := baseFor(limit, order)
	var filtered []warRoomIssue
	if allScope {
		filtered = filterFleetWarRoomIssuesWithQuery(allIssues, qText, severity, issueType, clusterFilter, namespaceFilter)
	} else {
		filtered = filterWarRoomIssues(allIssues, qText, severity, issueType)
	}
	queue := queueFor(scan, allIssues, filtered, query, base, limit, allScope && order == roomOrderClusters,
		func(size int) string { return baseFor(size, order) })
	returnURL := warRoomReturnURL(allScope, base, activeCtx, query, queue)
	for i := range scopedIssues {
		scopedIssues[i].ReturnURL = returnURL
	}
	for i := range queue.Rows {
		queue.Rows[i].ReturnURL = returnURL
	}
	stats := warRoomStatsFor(scopedIssues, activeCtx)
	// The critical figure is the live definition shared with the sidebar badge,
	// Cluster Overview and Fleet (countCriticalIssues): findings in this scan.
	// Retained open node incidents stay in the list below but are not counted
	// here, so the banner and badge agree for the same snapshot.
	if allScope {
		stats.activeCritical = critical
	} else {
		stats.activeCritical = countCriticalIssues(scan)
	}
	if allScope {
		queue.Live, queue.High = live, high
		for i := range queue.Rows {
			issue := &queue.Rows[i]
			if !warRoomAISupports(*issue) {
				continue
			}
			selector := warRoomAISelector(issue.Cluster, scans[issue.Cluster].incidentFingerprint(*issue), issue.Resource, issue.Container)
			issue.AIHref = investigationAIHref(issue.Cluster, selector, "warroom")
		}
	}

	var scannedAtMs int64
	clusterName := displayName(activeCtx)
	if scan != nil && scan.report != nil {
		scannedAtMs = scan.report.Timestamp.UnixMilli()
		clusterName = scan.report.ClusterName
	}

	clusterQ := ""
	if allScope {
		clusterQ = "?scope=all"
	} else if activeCtx != "" {
		clusterQ = "?cluster=" + url.QueryEscape(activeCtx)
	}
	filterActive := qText != "" || severity != "" || issueType != "" || clusterFilter != "" || namespaceFilter != ""
	queue.Pager.Filtered = filterActive
	classifications := uniqueClassifications(scopedIssues)
	status := fmt.Sprintf("Showing %d prioritized incident%s", len(queue.Rows), plural(len(queue.Rows)))
	if queue.Tab == "namespaces" {
		status = fmt.Sprintf("Showing %d namespace finding%s", len(queue.Rows), plural(len(queue.Rows)))
	}
	if queue.Tab == "nodes" {
		status = fmt.Sprintf("Showing %d node finding%s", len(queue.Rows), plural(len(queue.Rows)))
	}
	briefing := buildWarRoomBriefing(stats)
	if countsUnavailable {
		status = "Current findings unavailable"
		briefing = "This scope is not currently reporting. Check cluster coverage for the last successful scan."
	}
	if allScope {
		clusterName = "All Clusters"
	}
	// Reset and the summary metrics change the filters, not the operator's
	// choice of page size and order.
	resetURL := withWarRoomQuery("/warroom", activeCtx, "", "", "", limit)
	criticalURL := withWarRoomQuery("/warroom", activeCtx, "", "critical", "", limit)
	highURL := withWarRoomQuery("/warroom", activeCtx, "", "high", "", limit)
	incidentsURL := withWarRoomQuery("/incidents", activeCtx, qText, severity, issueType, defaultRoomLimit(false))
	if allScope {
		incidentsURL = incidentsQuery{AllScope: true, View: incidentViewWorkload, Status: store.RegistryStatusOpen,
			Search: qText, Severity: severity, IssueType: issueType}.Href()
		resetURL = withFleetWarRoomQuery("", "", "", "", "", limit, order)
		criticalURL = withFleetWarRoomQuery("", "critical", "", clusterFilter, namespaceFilter, limit, order)
		highURL = withFleetWarRoomQuery("", "high", "", clusterFilter, namespaceFilter, limit, order)
	}
	sidebar := sidebarDataFor("warroom", activeCtx, clusterName, clusterList, stats.activeCritical)
	if len(clusterList) > 1 {
		for i := range sidebar.Clusters {
			sidebar.Clusters[i].sidebarScope = sidebarScope{AllHref: "/warroom?scope=all", AllCurrent: allScope}
		}
	}
	if allScope {
		sidebar.WrHref = "/warroom?scope=all"
	}

	data := warRoomPageData{
		AllScope: allScope, CountsUnavailable: countsUnavailable, Coverage: coverage, Availability: availability,
		ClusterFilter: clusterFilter, NamespaceFilter: namespaceFilter,
		ClusterOptions: fleetClusterOptions(clusterList), NamespaceOptions: fleetNamespaceOptions(allIssues, clusterFilter),
		CriticalURL: criticalURL, HighURL: highURL,
		ClusterName:   clusterName,
		ActiveCtx:     activeCtx,
		StatusDesc:    fmt.Sprintf("%d issue(s) detected", len(allIssues)),
		DashURL:       "/" + clusterQ,
		Queue:         queue,
		ScannedAtMs:   scannedAtMs,
		Sidebar:       template.HTML(renderSidebar(sidebar)),
		TotalIssues:   len(scopedIssues),
		IncidentsHref: incidentsURL,
		ResetURL:      resetURL,
		Query:         qText, Severity: severity, Type: issueType,
		FilterActive: filterActive, Classifications: classifications,
		ShowingStatus: status, Briefing: briefing,
		ActiveCritical: stats.activeCritical, AffectedWorkloads: stats.affectedWorkloads,
		OldestActive: stats.oldest, HasOldestActive: stats.hasOldest,
		OldestActiveLabel: stats.oldestLabel, OldestActiveHref: stats.oldestHref,
		HighestRestarts: stats.highestRestarts, HasHighestRestarts: stats.hasHighestRestarts,
		NamespaceFindings: stats.namespaceFindings,
	}

	if limit != defaultRoomLimit(allScope) {
		data.LimitParam = limit
	}
	if allScope {
		data.Turns = order == roomOrderClusters
		data.TurnsURL = baseFor(limit, roomOrderClusters) + "&tab=" + queue.Tab
		data.PriorityURL = baseFor(limit, roomOrderPriority) + "&tab=" + queue.Tab
	}

	var buf strings.Builder
	if err := getWarRoomTmpl().Execute(&buf, data); err != nil {
		log.Printf("warroom template: %v", err)
		return ""
	}
	return buf.String()
}

// warRoomReturnURL is where an investigation opened from this page returns:
// the same filters, tab, order and page. It is empty for a single cluster's
// default view, which investigations already return to.
func warRoomReturnURL(allScope bool, base, activeCtx string, query url.Values, queue roomQueue) string {
	target := base
	if query.Has("tab") {
		target += "&tab=" + queue.Tab
	}
	if queue.Pager.Page > 1 {
		target += "&page=" + strconv.Itoa(queue.Pager.Page)
	}
	if !allScope && target == withWarRoomQuery("/warroom", activeCtx, "", "", "", defaultRoomLimit(false)) {
		return ""
	}
	return target
}
