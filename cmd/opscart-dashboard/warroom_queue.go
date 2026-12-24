package main

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

type roomQueue struct {
	Rows                                                                        []warRoomIssue
	Workloads, Namespaces, Nodes, First, Last, Matches, Page, Pages, Live, High int
	Tab, WorkURL, NamespaceURL, NodeURL, Prev, Next                             string
}

func queueFor(scan *clusterScan, all, filtered []warRoomIssue, query url.Values, base string, limit int) roomQueue {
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
	for _, f := range filtered {
		tab := "workloads"
		if f.IsNode {
			tab = "nodes"
		} else if isNamespaceFinding(f) {
			tab = "namespaces"
		}
		counts[tab]++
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
	q.Matches = counts[q.Tab]
	q.Pages = (q.Matches + limit - 1) / limit
	q.Page, _ = strconv.Atoi(query.Get("page"))
	if q.Page < 1 || q.Page > q.Pages {
		q.Page = 1
	}
	start := (q.Page - 1) * limit
	q.Last = min(start+limit, q.Matches)
	if q.Last > 0 {
		q.First = start + 1
	}
	q.Rows = make([]warRoomIssue, 0, q.Last-start)
	index := 0
	for _, f := range filtered {
		tab := "workloads"
		if f.IsNode {
			tab = "nodes"
		} else if isNamespaceFinding(f) {
			tab = "namespaces"
		}
		if tab != q.Tab {
			continue
		}
		if index >= start && index < q.Last {
			q.Rows = append(q.Rows, f)
		}
		index++
		if index >= q.Last {
			break
		}
	}
	for i := range q.Rows {
		q.Rows[i].Rank = q.First + i
	}
	link := base + "&tab=" + q.Tab + "&page="
	if q.Page > 1 {
		q.Prev = link + strconv.Itoa(q.Page-1)
	}
	if q.Page < q.Pages {
		q.Next = link + strconv.Itoa(q.Page+1)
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
