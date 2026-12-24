package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

type overviewTriage struct {
	High, Workloads, Nodes, Pods, SecurityFindings int
	HasPods, HasNodes, HasSecurity                 bool
	Affected                                       []affectedNamespace
}
type affectedNamespace struct {
	Name           string
	Critical, High int
}

// Use the current finding set for impact. Open node records may still appear
// in the ranked queue while resolution is pending.
func overviewImpact(scan *clusterScan, issues []warRoomIssue) overviewTriage {
	var out overviewTriage
	if scan == nil {
		return out
	}
	out.Nodes, out.HasNodes = len(scan.nodes), scan.nodes != nil
	out.HasPods = scan.namespacePodCounts != nil
	for _, n := range scan.namespacePodCounts {
		out.Pods += n
	}
	if scan.secAudit != nil {
		out.SecurityFindings = len(scan.secAudit.Issues)
		out.HasSecurity = true
	}
	for _, node := range scan.nodeHealth {
		if severity, _ := models.NodeConditionSeverity(node.ConditionType); severity == "high" {
			out.High++
		}
	}
	ns := map[string]affectedNamespace{}
	seen := map[models.WorkloadRef]bool{}
	for _, i := range issues {
		if i.IsNode {
			continue
		}
		if i.Severity == "high" {
			out.High++
		}
		if i.Namespace == "" || (i.Severity != "critical" && i.Severity != "high") {
			continue
		}
		row := ns[i.Namespace]
		row.Name = i.Namespace
		if i.Severity == "critical" {
			row.Critical++
		} else {
			row.High++
		}
		ns[i.Namespace] = row
		if isNamespaceFinding(i) || i.Resource == "" {
			continue
		}
		ref := scan.PodWorkloads[i.Namespace+"/"+i.Resource]
		if ref.Name == "" {
			ref.Name = i.Resource
			ref.Kind = "Pod"
		}
		ref.Namespace = i.Namespace
		seen[ref] = true
	}
	out.Workloads = len(seen)
	for _, row := range ns {
		out.Affected = append(out.Affected, row)
	}
	sort.Slice(out.Affected, func(i, j int) bool {
		a, b := out.Affected[i], out.Affected[j]
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.High != b.High {
			return a.High > b.High
		}
		return a.Name < b.Name
	})
	return out
}

func (i topIssue) ShortTitle() string {
	if i.IsNode || i.IssueType == "" {
		return i.Title
	}
	switch i.IssueType {
	case "oomkilled":
		return "Out of memory"
	case "probe_failure":
		return "Probe failure"
	}
	if label := classificationForIssue(i.IssueType); label != i.IssueType {
		return label
	}
	return issueTypeLabel(i.IssueType)
}

func (i topIssue) ExpandedTitle() string {
	if i.IssueType == store.IssueCrashLoop && i.GroupSize > 0 {
		return i.Scope() + " in CrashLoopBackOff"
	}
	return i.ShortTitle()
}

func (i topIssue) Scope() string {
	if i.GroupSize == 0 || i.IssueType == "" {
		return i.CountText
	}
	unit := "pod"
	if i.IsNode {
		unit = "node"
	} else if isNamespaceFinding(warRoomIssue{Type: i.IssueType}) {
		unit = "namespace"
	} else if i.IssueType == "privileged_container" {
		unit = "container"
	}
	return fmt.Sprintf("%d %s%s", i.GroupSize, unit, pluralS(i.GroupSize))
}

func (i topIssue) Caption() string {
	if i.IssueType == "" || i.IsNode || i.NamespaceTotal == 0 {
		return i.Subtitle
	}
	if i.GroupSize == 1 {
		return i.Namespace + " · " + i.Resource
	}
	return fmt.Sprintf("%d namespace%s affected", i.NamespaceTotal, pluralS(i.NamespaceTotal))
}

func (i topIssue) SeverityName() string {
	if i.Severity == "" {
		return ""
	}
	return strings.ToUpper(i.Severity[:1]) + i.Severity[1:]
}

func (line changeLine) ActivityName() string {
	switch line.EventReason {
	case "Resolved":
		return "Recovered"
	case "RestartMilestone":
		return "Restart milestone"
	case "SeverityChanged":
		return "Severity changed"
	case "":
		return "Updated"
	}
	return line.EventReason
}
func (line changeLine) TargetName() string {
	e := line.event
	if isNodeIncidentFingerprint(e.Fingerprint) {
		return e.Resource
	}
	if isNamespaceFinding(warRoomIssue{Type: e.IssueType}) {
		return "Namespace"
	}
	if store.IsPodFingerprint(e.Fingerprint) {
		return e.Resource // a Pod-scoped record is its own subject
	}
	return store.OwnerNameFromPod(e.Resource) // the record's legacy grouping key
}
func (line changeLine) ActivityNamespace() string { return line.event.Namespace }

type memoryMetric struct {
	Label, Icon, Tone, Description string
	Count                          int
	Examples                       []changeLine
}

func (d overviewPageData) MemoryMetrics() []memoryMetric {
	s := d.Scoreboard
	if s == nil {
		return nil
	}
	return []memoryMetric{
		{"Recurring", "repeat", "warn", "Incidents reopened at least once in retained history.", s.Reopened, formatChangeLines(s.RecurringExamples)},
		{"Active over 7 days", "calendar", "warn", "Current episode open longer than seven days.", s.ActiveOverWeek, formatChangeLines(s.LongExamples)},
		{"Accelerating restarts", "bolt", "bad", "Active incidents with accelerating restart counts.", s.Accelerating, formatChangeLines(s.AcceleratingExamples)},
		{"Recovered in 24h", "check", "good", "Distinct incidents resolved in the last day, including later reopenings.", s.RecoveredDay, formatChangeLines(s.RecoveredExamples)},
	}
}

// Reopening history is per incident. Multiple events or replicas must not
// inflate the number of recurring records in a finding group.
func annotateQueue(rows []topIssue, findings []warRoomIssue, records []store.IncidentSummary) {
	for n := range rows {
		row := &rows[n]
		if row.IssueType == "" {
			continue
		}
		if n == 0 {
			row.RankReason = "Highest severity in the queue."
			if len(rows) > 1 && rows[1].IssueType != "" && rows[1].Severity == row.Severity {
				row.RankReason = "First among equally sized groups at this severity."
				if row.GroupSize > rows[1].GroupSize {
					row.RankReason = "More findings than any other group at this severity."
				}
			}
		}
		if row.IsNode || len(records) == 0 {
			continue
		}
		type target struct{ ns, name string }
		members := map[target]bool{}
		for _, f := range findings {
			if f.Severity == row.Severity && f.Type == row.IssueType {
				members[target{f.Namespace, f.Resource}] = true
			}
		}
		for _, r := range records {
			if r.ReopenCount > 0 && r.IssueType == row.IssueType && members[target{r.Namespace, r.Resource}] {
				row.Recurring++
			}
		}
	}
}
