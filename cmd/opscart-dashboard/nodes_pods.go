package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

// podFinding is one existing War Room finding for a pod, with the exact
// evidence route for that pod, issue type and container.
type podFinding struct {
	Label, Tone, Severity, URL string
}

// podRow is one pod placed on a node. Placement alone never establishes
// causation: findings come from the existing analyzers, joined by exact
// namespace/pod identity, and a pod without a finding is shown as a plain
// snapshot.
type podRow struct {
	Namespace, Workload, Sub, Pod string
	Status, Detail, Tone          string
	Restarts                      int32
	Findings                      []podFinding
	Phase, Ready, Reason, Owner   string
	LastKnown                     bool
}

func (p podRow) Primary() podFinding { return p.Findings[0] }
func (p podRow) More() []podFinding  { return p.Findings[1:] }
func (p podRow) HasFinding() bool    { return len(p.Findings) > 0 }
func (p podRow) HasMore() bool       { return len(p.Findings) > 1 }
func (p podRow) MoreCount() int      { return len(p.Findings) - 1 }
func (p podRow) identity() string    { return p.Namespace + "/" + p.Pod }
func (p podRow) HasRestarts() bool   { return p.Restarts > 0 }
func (p podRow) RestartText() string { return formatCount(int(p.Restarts)) }
func (p podRow) rank() (int, int32)  { return p.findingRank(), p.Restarts }
func (p podRow) unhealthy() bool     { return p.Tone == "warn" || p.Tone == "bad" }
func (p podRow) findingRank() int    { return severityOrder(p.firstSeverity()) }
func (p podRow) firstSeverity() string {
	if len(p.Findings) == 0 {
		return ""
	}
	return p.Findings[0].Severity
}

func severityOrder(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "":
		return 9
	}
	return 4
}

// findingsIndex maps "namespace/pod" to that pod's findings in the existing
// War Room order (severity, then restarts). Namespace-scoped posture findings
// and node findings are not pod findings and are excluded.
type findingsIndex map[string][]warRoomIssue

func buildFindingsIndex(scan *clusterScan) findingsIndex {
	idx := make(findingsIndex)
	for _, issue := range collectWarRoomIssues(scan, 0) {
		if issue.IsNode || isNamespaceFinding(issue) || issue.Resource == "" {
			continue
		}
		key := issue.Namespace + "/" + issue.Resource
		idx[key] = append(idx[key], issue)
	}
	return idx
}

// findingsCache builds each scan's index at most once per request, so
// aggregated pages never recompute it per node.
type findingsCache map[*clusterScan]findingsIndex

func (c findingsCache) get(scan *clusterScan) findingsIndex {
	if idx, ok := c[scan]; ok {
		return idx
	}
	idx := buildFindingsIndex(scan)
	c[scan] = idx
	return idx
}

// buildPodRows lists every pod on the node, findings first. It returns nil
// when the scan carries no per-node projection.
func buildPodRows(n nodeRow, cache findingsCache) []podRow {
	if n.scan == nil || n.scan.nodePods == nil {
		return nil
	}
	idx := cache.get(n.scan)
	pods := n.scan.nodePods[n.Name]
	rows := make([]podRow, 0, len(pods))
	for _, p := range pods {
		rows = append(rows, newPodRow(n, p, idx[p.Namespace+"/"+p.Name]))
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ra, rb := a.findingRank(), b.findingRank(); ra != rb {
			return ra < rb
		}
		if a.unhealthy() != b.unhealthy() {
			return a.unhealthy()
		}
		if a.Restarts != b.Restarts {
			return a.Restarts > b.Restarts
		}
		return a.identity() < b.identity()
	})
	return rows
}

func newPodRow(n nodeRow, p nodePod, issues []warRoomIssue) podRow {
	row := podRow{Namespace: p.Namespace, Pod: p.Name, Restarts: p.Restarts, Phase: p.Phase,
		Reason: p.Reason, Ready: readyText(p), Workload: p.Name, Sub: "No mapped workload",
		Owner: "No mapped workload"}
	// Ownership comes only from the resolved pod->workload map, never from
	// pod name patterns. A StatefulSet instance keeps its own pod identity.
	if ref, ok := n.scan.PodWorkloads[p.Namespace+"/"+p.Name]; ok && ref.Name != "" {
		row.Owner = ref.Kind + " " + ref.Name
		row.Workload, row.Sub = ref.Name, ref.Kind+" · "+p.Name
		if ref.Kind == "StatefulSet" {
			row.Workload, row.Sub = p.Name, "StatefulSet "+ref.Name
		}
	}
	for _, issue := range issues {
		row.Findings = append(row.Findings, newPodFinding(issue, n.Cluster))
	}
	row.Status, row.Detail, row.Tone = podStatus(p, row.Findings)
	if n.LastKnown {
		row.LastKnown, row.Tone = true, mutedIfGood(row.Tone)
	}
	return row
}

func newPodFinding(issue warRoomIssue, cluster string) podFinding {
	label := issue.Classification
	if label == "" {
		label = classificationForIssue(issue.Type)
	}
	tone := "warn"
	if issue.Severity == "critical" {
		tone = "bad"
	}
	return podFinding{Label: label, Tone: tone, Severity: issue.Severity,
		URL: warRoomIssueURL(issue, cluster)}
}

func readyText(p nodePod) string {
	if p.TotalContainers == 0 {
		return "No containers reported"
	}
	return fmt.Sprintf("%d of %d containers ready", p.ReadyContainers, p.TotalContainers)
}

func podStatus(p nodePod, findings []podFinding) (status, detail, tone string) {
	if len(findings) > 0 {
		return findings[0].Label, "", findings[0].Tone
	}
	detail = ""
	tone = "good"
	if p.TotalContainers > 0 && p.ReadyContainers < p.TotalContainers {
		detail, tone = readyText(p), "warn"
		if p.Reason != "" {
			detail += " · " + p.Reason
		}
	}
	if p.Phase != "Running" {
		tone = "warn"
	}
	return p.Phase, detail, tone
}

// matches reports whether the row contains the search text in any identity
// field; used by the searchable per-node pod list.
func (p podRow) matches(search string) bool {
	search = strings.ToLower(search)
	for _, s := range []string{p.Namespace, p.Workload, p.Pod, p.Sub} {
		if strings.Contains(strings.ToLower(s), search) {
			return true
		}
	}
	return false
}

// nodeFindingEvidence summarizes the existing node-condition findings for one
// node, including the existing correlated placement counts and the
// investigation route, so the node-health evidence survives in the redesign.
type nodeFindingEvidence struct {
	Type, URL string
}

// nodePlacement carries the existing correlation summary for a node.
type nodePlacement struct {
	Workloads, Pods int
	Findings        []nodeFindingEvidence
}

func (p nodePlacement) Present() bool { return len(p.Findings) > 0 }

func buildNodePlacement(scan *clusterScan, cluster, node string) nodePlacement {
	var out nodePlacement
	if scan == nil {
		return out
	}
	for _, finding := range scan.nodeHealth {
		if finding.NodeName != node {
			continue
		}
		if len(out.Findings) == 0 {
			out.Workloads = len(finding.CorrelatedWorkloads)
			out.Pods = podTotal(finding.CorrelatedWorkloads)
		}
		issue := warRoomIssue{IsNode: true, Resource: node, Type: finding.ConditionType}
		out.Findings = append(out.Findings, nodeFindingEvidence{
			Type: finding.ConditionType, URL: warRoomIssueURL(issue, cluster)})
	}
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].Type < out.Findings[j].Type })
	return out
}

func podTotal(workloads []models.CorrelatedWorkload) int {
	total := 0
	for _, w := range workloads {
		total += w.PodCount
	}
	return total
}
