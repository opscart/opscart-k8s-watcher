package main

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

type roomQueue struct {
	Rows                                     []warRoomIssue
	Workloads, Namespaces, Nodes, Live, High int
	Tab, WorkURL, NamespaceURL, NodeURL      string
	Pager                                    pager
}

// roomTab names the queue tab a finding belongs to.
func roomTab(issue *warRoomIssue) string {
	switch {
	case issue.IsNode:
		return "nodes"
	case isNamespaceFinding(*issue):
		return "namespaces"
	default:
		return "workloads"
	}
}

// queueFor selects one page of the current tab. filtered must be in priority
// order; turns alternates clusters within each severity before paginating.
// sizeHref links to the same queue with another page size.
func queueFor(scan *clusterScan, all, filtered []warRoomIssue, query url.Values, base string, limit int, turns bool, sizeHref func(int) string) roomQueue {
	var q roomQueue
	for _, f := range all {
		if !f.IsNode {
			q.Live++
			if f.Severity == "high" {
				q.High++
			}
		}
	}
	if scan != nil {
		for _, n := range scan.nodeHealth {
			if sev, ok := models.NodeConditionSeverity(n.ConditionType); ok {
				q.Live++
				if sev == "high" {
					q.High++
				}
			}
		}
	}
	counts := map[string]int{}
	for i := range filtered {
		counts[roomTab(&filtered[i])]++
	}
	q.Workloads, q.Namespaces, q.Nodes = counts["workloads"], counts["namespaces"], counts["nodes"]
	q.Tab = query.Get("tab")
	if q.Tab != "workloads" && q.Tab != "namespaces" && q.Tab != "nodes" {
		q.Tab = "workloads"
		if q.Workloads == 0 {
			if q.Nodes > 0 {
				q.Tab = "nodes"
			} else if q.Namespaces > 0 {
				q.Tab = "namespaces"
			}
		}
	}
	q.WorkURL = base + "&tab=workloads"
	q.NamespaceURL = base + "&tab=namespaces"
	q.NodeURL = base + "&tab=nodes"

	picks := make([]roomPick, 0, counts[q.Tab])
	for i := range filtered {
		if roomTab(&filtered[i]) == q.Tab {
			picks = append(picks, roomPick{index: i})
		}
	}
	if turns {
		picks = takeTurns(filtered, picks)
	}

	link := base + "&tab=" + q.Tab
	page, _ := strconv.Atoi(query.Get("page"))
	q.Pager = newPager(len(picks), page, limit,
		func(n int) string {
			if n == 1 {
				return link
			}
			return link + "&page=" + strconv.Itoa(n)
		},
		func(size int) string { return sizeHref(size) + "&tab=" + q.Tab })
	q.Pager.Noun = strings.TrimSuffix(q.Tab, "s") + " finding"
	q.Pager.Label = "Queue pages"
	if len(picks) == 0 {
		return q
	}
	q.Rows = make([]warRoomIssue, 0, q.Pager.To-q.Pager.From+1)
	for i := q.Pager.From - 1; i < q.Pager.To; i++ {
		row := filtered[picks[i].index]
		row.Rank, row.ClusterTurn = i+1, picks[i].turn
		q.Rows = append(q.Rows, row)
	}
	return q
}
func (i warRoomIssue) QueueTitle() string {
	if i.IsNode {
		return i.Resource
	}
	if isNamespaceFinding(i) {
		return i.Namespace
	}
	if i.WorkloadName != "" {
		return i.WorkloadName
	}
	return i.Resource
}
func (i warRoomIssue) QueueRestarts() string {
	if i.RestartCount <= 0 {
		return "—"
	}
	return formatCount(i.RestartCount)
}

// Use the viewed context when the operator copies a command into a POSIX shell.
func scopedRoomCommand(command, cluster string) string {
	if cluster == "" || !strings.HasPrefix(command, "kubectl ") {
		return command
	}
	return command + " --context='" + strings.ReplaceAll(cluster, "'", "'\\''") + "'"
}
