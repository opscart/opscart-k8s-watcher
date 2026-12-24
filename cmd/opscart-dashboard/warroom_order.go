package main

import (
	"fmt"
	"strings"
)

// The All Clusters queue can be ordered two ways. Across clusters is the
// default and is left out of URLs; priority is the global severity and
// restart ranking. A single-cluster queue has only its own ranking.
const (
	roomOrderClusters = "clusters"
	roomOrderPriority = "priority"
)

func parseRoomOrder(raw string) string {
	if raw == roomOrderPriority {
		return roomOrderPriority
	}
	return roomOrderClusters
}

// roomPick is one queue position: an index into the ranked findings and,
// when clusters take turns, the finding's place among its own cluster's
// findings of the same severity.
type roomPick struct{ index, turn int }

// takeTurns reorders picks, which must already be in priority order, so that
// within each severity the clusters alternate. Each cluster's findings keep
// their relative order, and clusters go in the order of their top finding.
// It is a permutation: nothing is added, dropped or moved across severities.
func takeTurns(issues []warRoomIssue, picks []roomPick) []roomPick {
	out := make([]roomPick, 0, len(picks))
	for start := 0; start < len(picks); {
		rank := severityRank(issues[picks[start].index].Severity)
		slots := map[string]int{}
		var queues [][]int
		end := start
		for ; end < len(picks); end++ {
			issue := &issues[picks[end].index]
			if severityRank(issue.Severity) != rank {
				break
			}
			slot, seen := slots[issue.Cluster]
			if !seen {
				slot = len(queues)
				slots[issue.Cluster] = slot
				queues = append(queues, nil)
			}
			queues[slot] = append(queues[slot], picks[end].index)
		}
		for turn := 0; len(queues) > 0; turn++ {
			waiting := queues[:0]
			for _, queue := range queues {
				out = append(out, roomPick{index: queue[turn], turn: turn + 1})
				if turn+1 < len(queue) {
					waiting = append(waiting, queue)
				}
			}
			queues = waiting
		}
		start = end
	}
	return out
}

// rankReason explains an All Clusters position in the details panel.
func rankReason(issue warRoomIssue) string {
	if issue.ClusterTurn == 0 {
		return "Severity first, then restart count within the same severity. Ties use cluster and issue identity."
	}
	severity := strings.ToLower(issue.Severity)
	return fmt.Sprintf("Severity first. Within a severity, reporting clusters take turns, so one busy cluster cannot fill the queue. "+
		"This is number %d of the matching %s findings from %s, ordered by restart count. Ties use issue identity.",
		issue.ClusterTurn, severity, displayName(issue.Cluster))
}
