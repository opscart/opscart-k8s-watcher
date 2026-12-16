package main

import (
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// handleWarRoom returns up to 5 critical issues: crash-looping pods, unexpected
// privileged containers, and high-risk unprotected namespaces.
//
//	GET /api/warroom[?cluster=<ctx>]
//	[{"severity":"critical","type":"crash_loop","namespace":"...","resource":"...","message":"..."}]
func (srv *server) handleWarRoom(w http.ResponseWriter, r *http.Request) {
	ctx := srv.activeCtx(r)
	state := srv.getState(ctx)
	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("[]"))
		return
	}

	issues := collectWarRoomIssuesWithStore(scan, 5, srv.db, ctx)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(issues)
}

// ── War Room helpers ──────────────────────────────────────────────────────────

type warRoomIssue struct {
	Severity           string    `json:"severity"`
	Type               string    `json:"type"`
	Namespace          string    `json:"namespace"`
	Resource           string    `json:"resource"`
	Message            string    `json:"message"`
	ResourceAgeDays    int       `json:"age_days,omitempty"`
	IncidentFirstSeen  time.Time `json:"-"`
	KubectlCmd         string    `json:"kubectl_cmd,omitempty"`
	RestartCount       int       `json:"restart_count,omitempty"`
	Classification     string    `json:"classification,omitempty"`
	Container          string    `json:"container,omitempty"`
	WorkloadKind       string    `json:"workload_kind,omitempty"`
	WorkloadName       string    `json:"workload_name,omitempty"`
	Rank               int       `json:"rank,omitempty"`
	IsNode             bool      `json:"is_node,omitempty"`
	NodePool           string    `json:"node_pool,omitempty"`
	ColocatedWorkloads int       `json:"colocated_workloads,omitempty"`
	ColocatedPods      int       `json:"colocated_pods,omitempty"`
	HasPlacement       bool      `json:"has_placement,omitempty"`
	ConditionStatus    string    `json:"condition_status,omitempty"`
	// AIHref links to this issue's AI Analysis tab on the Investigation page.
	// Supported issues retain this link when AI is disabled so the page can
	// explain setup; it is never part of the War Room JSON API.
	AIHref       string `json:"-"`
	AIConfigured bool   `json:"-"`
}

type warRoomPageData struct {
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
	Limit              int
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

type warRoomStats struct {
	activeCritical, affectedWorkloads, oldest, highestRestarts, namespaceFindings int
	// retainedCriticalNodes counts critical node incidents that are still open
	// but whose condition is no longer observed in the current scan.
	retainedCriticalNodes         int
	hasOldest, hasHighestRestarts bool
	oldestLabel, oldestHref       string
}

func collectWarRoomIssues(scan *clusterScan, limit int) []warRoomIssue {
	if scan == nil {
		return nil
	}
	var issues []warRoomIssue

	// 1. Crash-looping / zombie pods
	if scan.wasteAudit != nil {
		for _, pod := range scan.wasteAudit.StalePods {
			if pod.Kind == analyzer.StalePodZombie {
				itype := zombieTypeForStatus(pod.Status)
				severity := pod.Severity
				if severity == "" {
					severity = "critical" // compatibility with older/synthetic StalePod values
				}
				issues = append(issues, warRoomIssue{
					Severity:        severity,
					Type:            itype,
					Namespace:       pod.Namespace,
					Resource:        pod.Name,
					Message:         fmt.Sprintf("%s — %d restarts · Resource Age: %d days", pod.Status, pod.RestartCount, pod.AgeDays),
					ResourceAgeDays: pod.AgeDays,
					KubectlCmd:      kubectlCmdForIssue(itype, pod.Name, pod.Namespace),
					RestartCount:    int(pod.RestartCount),
					Classification:  classificationForIssue(itype),
				})
			}
		}
	}

	// 2. Unexpected privileged containers (non-system or unexpected system ones)
	if scan.secAudit != nil {
		for _, issue := range scan.secAudit.Issues {
			if issue.Type == "privileged_container" && issue.Severity == "critical" {
				podName, containerName := issue.Name, ""
				if parts := strings.SplitN(issue.Name, "/", 2); len(parts) == 2 {
					podName, containerName = parts[0], parts[1]
				}
				issues = append(issues, warRoomIssue{
					Severity:       "critical",
					Type:           "privileged_container",
					Namespace:      issue.Namespace,
					Resource:       podName,
					Message:        issue.Description,
					KubectlCmd:     fmt.Sprintf("kubectl describe pod %s -n %s", podName, issue.Namespace),
					Classification: classificationForIssue("privileged_container"),
					Container:      containerName,
				})
			}
		}
	}

	// 3. High-risk unprotected namespaces
	if scan.netAudit != nil {
		// Every namespace NetworkPolicyAudit flagged as unprotected is a
		// real, current coverage gap — surface all of them, same as
		// idle_namespace below and the Namespaces page's Governance column
		// (namespaceGovernanceStates), neither of which gates on RiskLevel.
		// RiskLevel comes from analyzeRisk's namespace-name/pod-count
		// heuristic (network.go) — a reasonable prioritization signal, but
		// not a reliable "is this actually a finding" gate: a namespace
		// like "payments" with 5 pods and no "prod"/"staging" substring in
		// its name computes RiskLevel "LOW" despite being a real gap, which
		// used to make it silently vanish from War Room's own issue list
		// while the Namespaces page kept showing it as "Unprotected" —
		// two pages disagreeing about the same evidence. Previously gated
		// on ns.RiskLevel == "HIGH" only.
		for _, ns := range scan.netAudit.UnprotectedNamespaces {
			// Severity is driven by the same evidence the message text
			// already branches on — zero NetworkPolicies at all (no
			// protection whatsoever) vs. partial coverage (some protection
			// exists, the gap is narrower) — not by RiskLevel. RiskLevel is
			// a namespace-name/pod-count heuristic (analyzeRisk in
			// network.go); using it for severity would just move the same
			// unreliable "does this look important" guess from the
			// existence gate this fix removed to the urgency shown here.
			// Every other severity assignment in this codebase (pod-level
			// findings in waste_probe_evidence.go, host_network in
			// security.go) is driven by evidence directness/confirmation,
			// never by an environment-name guess — PolicyCount == 0 is
			// direct, unambiguous evidence of zero protection, matching
			// the "critical"-tier pattern elsewhere; a namespace with some
			// policies but a coverage gap is a narrower, softer finding.
			classification := "Missing NetworkPolicy"
			severity := "high"
			message := fmt.Sprintf("%d pods in namespace, no NetworkPolicy present", ns.PodCount)
			if ns.PolicyCount > 0 {
				// This namespace HAS policies — the gap is coverage,
				// not absence. Never claim "missing" when a policy
				// exists; state the actual gap.
				classification = "Incomplete NetworkPolicy coverage"
				severity = "medium"
				policyWord := "policy"
				if ns.PolicyCount != 1 {
					policyWord = "policies"
				}
				message = fmt.Sprintf("%d of %d observed pods lack configured ingress and egress coverage (%d %s present)",
					ns.CoverageGapPodCount, ns.PodCount, ns.PolicyCount, policyWord)
			}
			issues = append(issues, warRoomIssue{
				Severity:       severity,
				Type:           "unprotected_namespace",
				Namespace:      ns.Name,
				Resource:       "namespace",
				Message:        message,
				KubectlCmd:     fmt.Sprintf("kubectl get networkpolicies -n %s", ns.Name),
				Classification: classification,
			})
		}
	}
	// 4. Idle/abandoned namespaces are posture findings, not workloads.
	if scan.wasteAudit != nil {
		for _, ns := range scan.wasteAudit.AbandonedNamespaces {
			issues = append(issues, warRoomIssue{
				Severity: "high", Type: "idle_namespace", Namespace: ns.Name,
				Resource: "namespace", Message: ns.Reason, ResourceAgeDays: ns.AgeDays,
				KubectlCmd:     fmt.Sprintf("kubectl get pods -n %s", ns.Name),
				Classification: "Idle namespace",
			})
		}
	}
	sortWarRoomIssues(issues)

	if limit > 0 && len(issues) > limit {
		return issues[:limit]
	}
	return issues
}

func sortWarRoomIssues(issues []warRoomIssue) {
	// Sort: critical first, then by restart count descending. Stable ordering
	// preserves the established source order for otherwise equal issues.
	severityOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sort.SliceStable(issues, func(i, j int) bool {
		si := severityOrder[issues[i].Severity]
		sj := severityOrder[issues[j].Severity]
		if si != sj {
			return si < sj
		}
		// Within same severity: higher restart count = more urgent
		return issues[i].RestartCount > issues[j].RestartCount
	})
}

func collectWarRoomIssuesWithStore(scan *clusterScan, limit int, db store.Store, cluster string) []warRoomIssue {
	issues := collectWarRoomIssues(scan, 0)
	issues = append(issues, collectActiveNodeWarRoomIssues(scan, db, cluster)...)
	sortWarRoomIssues(issues)
	if limit > 0 && len(issues) > limit {
		issues = issues[:limit]
	}
	return issues
}

func collectActiveNodeWarRoomIssues(scan *clusterScan, db store.Store, cluster string) []warRoomIssue {
	if db == nil {
		return nil
	}
	incidents, err := queryAllIncidentSummaries(db, store.IncidentFilter{Cluster: cluster, Status: "active"})
	if err != nil {
		return nil
	}
	findings := make(map[string]map[string]models.NodeConditionFinding)
	if scan != nil {
		for _, finding := range scan.nodeHealth {
			if findings[finding.NodeName] == nil {
				findings[finding.NodeName] = make(map[string]models.NodeConditionFinding)
			}
			findings[finding.NodeName][finding.ConditionType] = finding
		}
	}

	var issues []warRoomIssue
	for _, incident := range incidents {
		if incident.Status != "active" || !isNodeIncidentFingerprint(incident.Fingerprint) {
			continue
		}
		severity, ok := nodeWarRoomSeverity(incident.IssueType)
		if !ok {
			continue
		}
		finding, hasPlacement := findings[incident.Resource][incident.IssueType]
		workloads, pods := len(finding.CorrelatedWorkloads), 0
		for _, workload := range finding.CorrelatedWorkloads {
			pods += workload.PodCount
		}
		message := ""
		if hasPlacement {
			message = nodePlacementSummary(workloads, pods)
		}
		issues = append(issues, warRoomIssue{
			Severity: severity, Type: incident.IssueType, Resource: incident.Resource,
			Message:        message,
			KubectlCmd:     fmt.Sprintf("kubectl describe node %s", incident.Resource),
			Classification: incident.IssueType, IncidentFirstSeen: incident.FirstSeen,
			WorkloadKind: "Node", WorkloadName: incident.Resource, IsNode: true,
			NodePool: finding.NodePool, ColocatedWorkloads: workloads, ColocatedPods: pods, HasPlacement: hasPlacement,
			ConditionStatus: finding.ConditionStatus,
		})
	}
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].Resource != issues[j].Resource {
			return issues[i].Resource < issues[j].Resource
		}
		return issues[i].Type < issues[j].Type
	})
	return issues
}

func isNodeIncidentFingerprint(fingerprint string) bool {
	parts := strings.Split(fingerprint, "/")
	return len(parts) == 4 && parts[0] == "cluster" && parts[1] == "Node"
}

func nodeWarRoomSeverity(conditionType string) (string, bool) {
	return models.NodeConditionSeverity(conditionType)
}

func nodePlacementSummary(workloads, pods int) string {
	return fmt.Sprintf("%d colocated workload%s · %d pod%s", workloads, plural(workloads), pods, plural(pods))
}

func nodeConditionLabel(issue warRoomIssue) string {
	if issue.Type == "Ready" && issue.ConditionStatus != "" {
		return "Ready=" + issue.ConditionStatus
	}
	return issue.Type
}

// ── War Room page ─────────────────────────────────────────────────────────────

func (srv *server) handleWarRoomPage(w http.ResponseWriter, r *http.Request) {
	if canonical, changed := canonicalWarRoomQuery(r.URL.Query()); changed {
		target := "/warroom"
		if encoded := canonical.Encode(); encoded != "" {
			target += "?" + encoded
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	ctx, ok := srv.warRoomCluster(r)
	if !ok {
		http.Error(w, "unknown cluster", http.StatusBadRequest)
		return
	}
	state := srv.getState(ctx)

	state.mu.RLock()
	scan := state.scan
	state.mu.RUnlock()

	if scan == nil {
		if err := state.refresh(srv.clusterList); err != nil {
			srv.writeUnavailable(w, r, ctx)
			return
		}
		state.mu.RLock()
		scan = state.scan
		state.mu.RUnlock()
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	aiEnabled := srv.aiProvider != nil && srv.aiRuntime != nil && srv.aiRuntime.cache != nil
	fmt.Fprint(w, renderWarRoomPageWithAI(scan, ctx, srv.clusterList, r.URL.Query(), srv.db, aiEnabled))
}

func renderWarRoomPage(scan *clusterScan, activeCtx string, clusterList []string) string {
	return renderWarRoomPageWithStore(scan, activeCtx, clusterList, nil, nil)
}

func renderWarRoomPageWithFilters(scan *clusterScan, activeCtx string, clusterList []string, query url.Values) string {
	return renderWarRoomPageWithStore(scan, activeCtx, clusterList, query, nil)
}

func renderWarRoomPageWithStore(scan *clusterScan, activeCtx string, clusterList []string, query url.Values, db store.Store) string {
	return renderWarRoomPageWithAI(scan, activeCtx, clusterList, query, db, false)
}

// renderWarRoomPageWithAI decorates each supported issue with a compact AI
// link. When AI is disabled, the link leads to setup guidance. It never
// captures or hashes per-issue evidence to do so.
func renderWarRoomPageWithAI(scan *clusterScan, activeCtx string, clusterList []string, query url.Values, db store.Store, aiConfigured bool) string {
	allIssues := collectWarRoomIssuesWithStore(scan, 0, db, activeCtx)
	for i := range allIssues {
		enrichWarRoomIdentity(&allIssues[i], scan)
	}
	enrichWarRoomIncidentFirstSeen(allIssues, db, activeCtx)
	// Supported issues remain discoverable when AI is disabled; their links
	// lead to a read-only setup page with no generation controls.
	enrichWarRoomAIHrefs(allIssues, scan, activeCtx, db)
	for i := range allIssues {
		allIssues[i].AIConfigured = aiConfigured
	}
	stats := warRoomStatsFor(allIssues, activeCtx)
	// The critical figure is the live definition shared with the sidebar badge,
	// Cluster Overview and Fleet (countCriticalIssues): findings in this scan.
	// Retained open node incidents stay in the list below but are not counted
	// here, so the banner and badge agree for the same snapshot.
	stats.activeCritical = countCriticalIssues(scan)
	qText := strings.TrimSpace(query.Get("q"))
	severity := strings.ToLower(strings.TrimSpace(query.Get("severity")))
	issueType := strings.TrimSpace(query.Get("type"))
	limit := parseWarRoomLimit(query.Get("limit"))
	filtered := filterWarRoomIssues(allIssues, qText, severity, issueType)
	queue := queueFor(scan, allIssues, filtered, query, withWarRoomQuery("/warroom", activeCtx, qText, severity, issueType, limit), limit)

	var scannedAtMs int64
	clusterName := displayName(activeCtx)
	if scan != nil && scan.report != nil {
		scannedAtMs = scan.report.Timestamp.UnixMilli()
		clusterName = scan.report.ClusterName
	}

	clusterQ := ""
	if activeCtx != "" {
		clusterQ = "?cluster=" + url.QueryEscape(activeCtx)
	}
	filterActive := qText != "" || severity != "" || issueType != "" || limit != 9
	classifications := uniqueClassifications(allIssues)
	status := fmt.Sprintf("Showing %d prioritized incident%s", len(queue.Rows), plural(len(queue.Rows)))
	if queue.Tab == "namespaces" {
		status = fmt.Sprintf("Showing %d namespace finding%s", len(queue.Rows), plural(len(queue.Rows)))
	}
	if queue.Tab == "nodes" {
		status = fmt.Sprintf("Showing %d node finding%s", len(queue.Rows), plural(len(queue.Rows)))
	}
	briefing := buildWarRoomBriefing(stats)

	data := warRoomPageData{
		ClusterName:   clusterName,
		ActiveCtx:     activeCtx,
		StatusDesc:    fmt.Sprintf("%d issue(s) detected", len(allIssues)),
		DashURL:       "/" + clusterQ,
		Queue:         queue,
		ScannedAtMs:   scannedAtMs,
		Sidebar:       template.HTML(buildSidebar("warroom", activeCtx, clusterName, clusterList, countCriticalIssues(scan))),
		TotalIssues:   len(allIssues),
		IncidentsHref: withWarRoomQuery("/incidents", activeCtx, qText, severity, issueType, limit),
		ResetURL:      "/warroom" + clusterQ,
		Query:         qText, Severity: severity, Type: issueType, Limit: limit,
		FilterActive: filterActive, Classifications: classifications,
		ShowingStatus: status, Briefing: briefing,
		ActiveCritical: stats.activeCritical, AffectedWorkloads: stats.affectedWorkloads,
		OldestActive: stats.oldest, HasOldestActive: stats.hasOldest,
		OldestActiveLabel: stats.oldestLabel, OldestActiveHref: stats.oldestHref,
		HighestRestarts: stats.highestRestarts, HasHighestRestarts: stats.hasHighestRestarts,
		NamespaceFindings: stats.namespaceFindings,
	}

	var buf strings.Builder
	if err := getWarRoomTmpl().Execute(&buf, data); err != nil {
		log.Printf("warroom template: %v", err)
		return ""
	}
	return buf.String()
}

// enrichWarRoomAIHrefs sets AIHref on every issue that has a currently
// supported, active AI selection. It calls collectWarRoomAISelections once
// for the whole page rather than per card — that call only enriches identity
// and computes the opaque selector (warRoomAIFingerprint/warRoomAISelector),
// it never captures or hashes evidence, so this stays cheap regardless of
// issue count.
func enrichWarRoomAIHrefs(issues []warRoomIssue, scan *clusterScan, cluster string, db store.Store) {
	selections := collectWarRoomAISelections(scan, cluster, db)
	if len(selections) == 0 {
		return
	}
	hrefs := make(map[string]string, len(selections))
	for _, selection := range selections {
		hrefs[warRoomAIIssueKey(selection.Issue)] = investigationAIHref(cluster, selection.Selector, "warroom")
	}
	for i := range issues {
		issues[i].AIHref = hrefs[warRoomAIIssueKey(issues[i])]
	}
}

// warRoomAIIssueKey identifies an issue for AI-selection matching purposes,
// independent of display-only fields such as Message or Classification.
func warRoomAIIssueKey(issue warRoomIssue) string {
	return fmt.Sprintf("%t\x00%s\x00%s\x00%s\x00%s", issue.IsNode, issue.Namespace, issue.Resource, store.CanonicalIssueType(issue.Type), issue.Container)
}

func enrichWarRoomIncidentFirstSeen(issues []warRoomIssue, db store.Store, cluster string) {
	if db == nil {
		return
	}
	incidents, _, err := db.QueryIncidents(store.IncidentFilter{Cluster: cluster, Status: "active", PerPage: 200})
	if err != nil {
		return
	}
	type key struct{ namespace, resource, issueType string }
	firstSeen := make(map[key]time.Time, len(incidents))
	for _, incident := range incidents {
		firstSeen[key{incident.Namespace, incident.Resource, incident.IssueType}] = incident.FirstSeen
	}
	for i := range issues {
		issues[i].IncidentFirstSeen = firstSeen[key{issues[i].Namespace, issues[i].Resource, issues[i].Type}]
	}
}

func canonicalWarRoomQuery(query url.Values) (url.Values, bool) {
	canonical := make(url.Values, len(query))
	for key, values := range query {
		canonical[key] = append([]string(nil), values...)
	}
	changed := false
	for _, key := range []string{"q", "severity", "type"} {
		if values, exists := canonical[key]; exists && strings.TrimSpace(firstValue(values)) == "" {
			canonical.Del(key)
			changed = true
		}
	}
	if values, exists := canonical["limit"]; exists {
		raw := firstValue(values)
		if raw == "9" || (raw != "12" && raw != "25" && raw != "50") {
			canonical.Del("limit")
			changed = true
		}
	}
	return canonical, changed
}

func firstValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func parseWarRoomLimit(raw string) int {
	switch raw {
	case "12":
		return 12
	case "25":
		return 25
	case "50":
		return 50
	default:
		return 9
	}
}

func isNamespaceFinding(issue warRoomIssue) bool {
	return issue.Type == "unprotected_namespace" || issue.Type == "idle_namespace"
}

func classificationForIssue(issueType string) string {
	switch issueType {
	case "crash_loop":
		return "CrashLoopBackOff"
	case "oomkilled":
		return "OOMKilled"
	case "image_pull_backoff":
		return "ImagePullBackOff"
	case store.IssuePodStartupBlocked:
		return "Pod startup blocked"
	case "probe_failure":
		return "Probe failure"
	case "privileged_container":
		return "Privileged container"
	case "unprotected_namespace":
		return "NetworkPolicy coverage gap"
	case "idle_namespace":
		return "Idle namespace"
	default:
		return issueType
	}
}

func enrichWarRoomIdentity(issue *warRoomIssue, scan *clusterScan) {
	if issue.Classification == "" {
		issue.Classification = classificationForIssue(issue.Type)
	}
	if issue.IsNode {
		issue.WorkloadKind, issue.WorkloadName = "Node", issue.Resource
		return
	}
	if isNamespaceFinding(*issue) {
		issue.WorkloadKind, issue.WorkloadName = "Namespace", issue.Namespace
		return
	}
	issue.WorkloadKind, issue.WorkloadName = "Pod", issue.Resource

	// Confirmed ownership first (scan.PodWorkloads — real OwnerReferences
	// captured during pod enumeration), never a name-pattern guess. A
	// Deployment pod literally named like a StatefulSet's replica (e.g.
	// "worker-0" in a namespace that also has a StatefulSet "worker")
	// cannot be misattributed this way, unlike the prefix-matching
	// fallback below.
	if scan != nil && scan.PodWorkloads != nil {
		if ref, ok := scan.PodWorkloads[issue.Namespace+"/"+issue.Resource]; ok {
			if ref.Kind == "StatefulSet" {
				// War Room stays instance-scoped for StatefulSets (design
				// contract: prometheus-0 and prometheus-1 keep separate
				// histories) — only the Kind is confirmed here, the pod's
				// own identity is kept as WorkloadName.
				issue.WorkloadKind, issue.WorkloadName = "StatefulSet", issue.Resource
			} else {
				issue.WorkloadKind, issue.WorkloadName = ref.Kind, ref.Name
			}
			return
		}
	}

	// Fallback: no confirmed mapping (e.g. scan.PodWorkloads unset in a
	// synthetic test fixture, or a namespace-filtered scan that didn't
	// enumerate this pod). Name-pattern heuristic, same as before this
	// fix — can theoretically misattribute on a naming collision, which
	// is exactly why the confirmed path above is preferred whenever
	// available.
	owner := store.OwnerNameFromPod(issue.Resource)
	if scan == nil {
		if owner != issue.Resource {
			issue.WorkloadKind, issue.WorkloadName = "Deployment", owner
		}
		return
	}
	for _, workload := range scan.AllWorkloads {
		if workload.Namespace != issue.Namespace {
			continue
		}
		if workload.Name == owner {
			issue.WorkloadKind, issue.WorkloadName = workload.Kind, owner
			return
		}
		if strings.HasPrefix(issue.Resource, workload.Name+"-") {
			switch workload.Kind {
			case "StatefulSet":
				// OwnerNameFromPod deliberately retains StatefulSet ordinals.
				issue.WorkloadKind, issue.WorkloadName = workload.Kind, owner
			case "DaemonSet":
				issue.WorkloadKind, issue.WorkloadName = workload.Kind, workload.Name
			}
			return
		}
	}
	if owner != issue.Resource {
		issue.WorkloadKind, issue.WorkloadName = "Deployment", owner
	}
}

func filterWarRoomIssues(issues []warRoomIssue, query, severity, issueType string) []warRoomIssue {
	needle := strings.ToLower(query)
	var filtered []warRoomIssue
	for _, issue := range issues {
		if severity != "" && issue.Severity != severity {
			continue
		}
		if issueType != "" && issue.Type != issueType {
			continue
		}
		if needle != "" {
			haystack := strings.ToLower(strings.Join([]string{
				issue.WorkloadKind, issue.WorkloadName, issue.Resource, issue.Namespace,
				issue.Classification, issue.Container,
			}, " "))
			if !strings.Contains(haystack, needle) {
				continue
			}
		}
		filtered = append(filtered, issue)
	}
	return filtered
}

func uniqueClassifications(issues []warRoomIssue) []warRoomFilterOption {
	labels := map[string]string{}
	for _, issue := range issues {
		labels[issue.Type] = issue.Classification
	}
	var options []warRoomFilterOption
	for value, label := range labels {
		options = append(options, warRoomFilterOption{Value: value, Label: label})
	}
	sort.Slice(options, func(i, j int) bool { return options[i].Label < options[j].Label })
	return options
}

func warRoomStatsFor(issues []warRoomIssue, activeCtx string) warRoomStats {
	stats := warRoomStats{}
	workloads := map[string]bool{}
	for _, issue := range issues {
		if !issue.IncidentFirstSeen.IsZero() {
			incidentAgeDays := int(time.Since(issue.IncidentFirstSeen).Hours() / 24)
			if !stats.hasOldest || incidentAgeDays > stats.oldest {
				stats.oldest, stats.hasOldest = incidentAgeDays, true
				stats.oldestLabel = topIssueResourceLabel(issue.Resource, issue.Namespace, issue.Type)
				stats.oldestHref = warRoomIssueURL(issue, activeCtx)
			}
		}
		if isNamespaceFinding(issue) {
			stats.namespaceFindings++
			continue
		}
		if issue.Severity == "critical" {
			if issue.IsNode && !issue.HasPlacement {
				stats.retainedCriticalNodes++
			} else {
				stats.activeCritical++
			}
		}
		if !issue.IsNode && issue.WorkloadName != "" {
			workloads[issue.Namespace+"\x00"+issue.WorkloadKind+"\x00"+issue.WorkloadName] = true
		}
		if issue.RestartCount > 0 && (!stats.hasHighestRestarts || issue.RestartCount > stats.highestRestarts) {
			stats.highestRestarts, stats.hasHighestRestarts = issue.RestartCount, true
		}
	}
	stats.affectedWorkloads = len(workloads)
	return stats
}

func buildWarRoomBriefing(stats warRoomStats) string {
	briefing := fmt.Sprintf("%d live critical finding%s across %d active workload%s.",
		stats.activeCritical, plural(stats.activeCritical), stats.affectedWorkloads, plural(stats.affectedWorkloads))
	if stats.retainedCriticalNodes > 0 {
		briefing += fmt.Sprintf(" %d more critical node incident%s remain open pending resolution.",
			stats.retainedCriticalNodes, plural(stats.retainedCriticalNodes))
	}
	var facts []string
	if stats.hasOldest {
		facts = append(facts, fmt.Sprintf("the oldest active incident is %d day%s old", stats.oldest, plural(stats.oldest)))
	}
	if stats.hasHighestRestarts {
		facts = append(facts, fmt.Sprintf("the highest observed restart count is %s", formatCount(stats.highestRestarts)))
	}
	if len(facts) > 0 {
		briefing += " " + strings.ToUpper(facts[0][:1]) + facts[0][1:]
		if len(facts) > 1 {
			briefing += "; " + facts[1]
		}
		briefing += "."
	}
	return briefing
}

func plural(count int) string {
	if count == 1 {
		return ""
	}
	return "s"
}

func formatCount(count int) string {
	s := fmt.Sprintf("%d", count)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func withWarRoomQuery(path, activeCtx, query, severity, issueType string, limit int) string {
	values := url.Values{}
	if activeCtx != "" {
		values.Set("cluster", activeCtx)
	}
	if query != "" {
		values.Set("q", query)
	}
	if severity != "" {
		values.Set("severity", severity)
	}
	if issueType != "" {
		values.Set("type", issueType)
	}
	values.Set("limit", fmt.Sprintf("%d", limit))
	return path + "?" + values.Encode()
}

var warRoomTmplOnce sync.Once
var warRoomTmpl *template.Template

func getWarRoomTmpl() *template.Template {
	warRoomTmplOnce.Do(func() {
		warRoomTmpl = template.Must(
			template.New("warroom.html").Funcs(template.FuncMap{
				"renderCard": func(issue warRoomIssue, activeCtx string) template.HTML {
					return template.HTML(renderWarRoomCard(issue, activeCtx))
				},
			}).ParseFS(templateFS, "templates/base.html", "templates/warroom.html"),
		)
	})
	return warRoomTmpl
}

func renderWarRoomCard(issue warRoomIssue, activeCtx string) string {
	if issue.Severity == "" {
		issue.Severity = "critical"
	}
	if issue.Classification == "" {
		issue.Classification = classificationForIssue(issue.Type)
	}
	sc := "c"
	bl := strings.ToUpper(issue.Severity)
	if issue.Severity != "critical" {
		sc = "w"
	}

	cardClass := ""
	if issue.Rank == 1 {
		cardClass = " featured"
	}
	if isNamespaceFinding(issue) {
		cardClass += " posture-card"
	}
	identity := issue.WorkloadKind + "/" + issue.WorkloadName
	if issue.IsNode {
		identity = fmt.Sprintf("%s on %s", nodeConditionLabel(issue), issue.Resource)
	} else if isNamespaceFinding(issue) {
		identity = "Namespace/" + issue.Namespace
	} else if issue.WorkloadKind == "" {
		owner := store.OwnerNameFromPod(issue.Resource)
		if owner != issue.Resource {
			identity = "Deployment/" + owner
		} else {
			identity = "Pod/" + issue.Resource
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`<article class="wr-card %s %s%s">`, sc, "wr-type-"+strings.ReplaceAll(issue.Type, "_", "-"), cardClass))
	sb.WriteString(`<div class="wr-top">`)
	if issue.Rank > 0 {
		sb.WriteString(fmt.Sprintf(`<span class="rank-badge">#%d</span>`, issue.Rank))
	}
	sb.WriteString(fmt.Sprintf(`<span class="badge %s">%s</span></div>`, sc, template.HTMLEscapeString(bl)))
	sb.WriteString(fmt.Sprintf(`<div class="wr-name" title="%s">%s</div>`, template.HTMLEscapeString(identity), template.HTMLEscapeString(issue.QueueTitle())))
	if issue.WorkloadKind != "" && !issue.IsNode && !isNamespaceFinding(issue) {
		sb.WriteString(`<div class="wr-kind">` + template.HTMLEscapeString(issue.WorkloadKind) + ` · ` + template.HTMLEscapeString(issue.Namespace) + `</div>`)
	}

	if issue.IsNode {
		if issue.NodePool != "" {
			sb.WriteString(fmt.Sprintf(`<div class="wr-focus" title="Node pool: %s">Node pool: %s</div>`, template.HTMLEscapeString(issue.NodePool), template.HTMLEscapeString(issue.NodePool)))
		}
	} else if !isNamespaceFinding(issue) {
		sb.WriteString(fmt.Sprintf(`<div class="wr-focus" title="Focus Pod: %s">Focus Pod: %s</div>`, template.HTMLEscapeString(issue.Resource), template.HTMLEscapeString(issue.Resource)))
		if issue.Container != "" {
			sb.WriteString(fmt.Sprintf(`<div class="wr-focus" title="Container: %s">Container: %s</div>`, template.HTMLEscapeString(issue.Container), template.HTMLEscapeString(issue.Container)))
		}
	}
	if !issue.IsNode {
		sb.WriteString(fmt.Sprintf(`<div class="wr-ns" title="Namespace: %s">Namespace: %s</div>`, template.HTMLEscapeString(issue.Namespace), template.HTMLEscapeString(issue.Namespace)))
	}
	activeFor, restarts := "—", "—"
	if !issue.IncidentFirstSeen.IsZero() {
		activeFor = fmt.Sprintf("%dd", int(time.Since(issue.IncidentFirstSeen).Hours()/24))
	}
	if issue.RestartCount > 0 {
		restarts = formatCount(issue.RestartCount)
	}
	sb.WriteString(`<div class="wr-evidence">`)
	sb.WriteString(fmt.Sprintf(`<div><span>Classification</span><strong title="%s">%s</strong></div>`, template.HTMLEscapeString(issue.Classification), template.HTMLEscapeString(issue.Classification)))
	sb.WriteString(fmt.Sprintf(`<div><span>Active For</span><strong>%s</strong></div>`, activeFor))
	if issue.IsNode && issue.HasPlacement {
		sb.WriteString(fmt.Sprintf(`<div><span>Placement</span><strong>%s</strong></div>`, template.HTMLEscapeString(issue.Message)))
	} else if !issue.IsNode {
		sb.WriteString(fmt.Sprintf(`<div><span>Restarts</span><strong>%s</strong></div>`, restarts))
	}
	sb.WriteString(`</div>`)
	if isNamespaceFinding(issue) && issue.Message != "" {
		sb.WriteString(fmt.Sprintf(`<div class="wr-reason">%s</div>`, template.HTMLEscapeString(issue.Message)))
	}
	if issue.Rank > 0 && !isNamespaceFinding(issue) && !issue.IsNode {
		sb.WriteString(`<div class="wr-why"><strong>Why this rank?</strong><p>Severity first, then restart count within the same severity. Ties keep scan order.</p></div>`)
	}
	sb.WriteString(`<footer class="wr-actions">`)
	// Investigate button — links to investigation page
	if investigationHref := warRoomIssueURL(issue, activeCtx); investigationHref != "/warroom" {
		label := "Investigate →"
		if issue.IsNode {
			label = "View node health →"
		}
		sb.WriteString(fmt.Sprintf(
			`<a class="investigate-btn" href="%s">%s</a>`,
			investigationHref, label))
	}
	if issue.AIHref != "" {
		label, title := "AI analysis", "Open AI analysis for this issue"
		if !issue.AIConfigured {
			label, title = "AI setup", "AI analysis requires deployment configuration"
		}
		sb.WriteString(fmt.Sprintf(
			`<a class="ai-chip" href="%s" title="%s"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" style="vertical-align:-2px"><path d="M12 3 L14.1 9.9 L21 12 L14.1 14.1 L12 21 L9.9 14.1 L3 12 L9.9 9.9 Z"/></svg> %s</a>`,
			template.HTMLEscapeString(issue.AIHref), title, label))
	}
	sb.WriteString(`</footer>`)
	if issue.KubectlCmd != "" {
		sb.WriteString(`<div class="wr-cmd"><strong>kubectl command</strong><button type="button" class="copy-btn" aria-live="polite">Copy</button><code>` + template.HTMLEscapeString(scopedRoomCommand(issue.KubectlCmd, activeCtx)) + `</code></div>`)
	}
	if href := warRoomIssueURL(issue, activeCtx); href != "/warroom" && !issue.IncidentFirstSeen.IsZero() && !issue.IsNode && !isNamespaceFinding(issue) {
		sb.WriteString(`<a class="timeline-link" href="` + template.HTMLEscapeString(href) + `#incident-timeline">View timeline →</a>`)
	}
	sb.WriteString(`</article>`)
	return sb.String()
}

func warRoomIssueURL(issue warRoomIssue, activeCtx string) string {
	if issue.IsNode {
		values := url.Values{"node": {issue.Resource}, "type": {issue.Type}, "from": {"warroom"}}
		if activeCtx != "" {
			values.Set("cluster", activeCtx)
		}
		return "/investigate?" + values.Encode()
	}
	pod := issue.Resource
	if issue.Container != "" {
		pod += "/" + issue.Container
	}
	return investigateURL(issue.Namespace, pod, issue.Type, activeCtx)
}

// ── War Room page helpers ──────────────────────────────────────────────────────

func zombieTypeForStatus(status string) string {
	switch canonical := store.CanonicalIssueType(status); canonical {
	case store.IssueOOMKilled, store.IssueImagePullBackOff, store.IssueProbeFailure,
		store.IssueCrashLoop, store.IssueHighRestartCount, store.IssuePodStartupBlocked:
		return canonical
	default:
		return store.IssueCrashLoop
	}
}

func kubectlCmdForIssue(issueType, resource, namespace string) string {
	switch issueType {
	case "crash_loop":
		return fmt.Sprintf("kubectl logs %s -n %s --previous", resource, namespace)
	case "probe_failure":
		return fmt.Sprintf("kubectl describe pod %s -n %s", resource, namespace)
	default:
		return fmt.Sprintf("kubectl describe pod %s -n %s", resource, namespace)
	}
}
