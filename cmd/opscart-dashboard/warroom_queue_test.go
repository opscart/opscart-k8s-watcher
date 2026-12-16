package main

import (
	"net/url"
	"testing"
	"time"
)

func TestQueuePagingAndScope(t *testing.T) {
	issues := []warRoomIssue{{IsNode: true, Severity: "critical", Resource: "old-node"}, {Type: "unprotected_namespace", Severity: "high", Namespace: "payments"}}
	for i := 0; i < 13; i++ {
		issues = append(issues, warRoomIssue{Type: "crash_loop", Severity: "critical"})
	}
	base := withWarRoomQuery("/warroom", "demo/test", "a b", "", "", 12)
	q := queueFor(nil, issues, issues, url.Values{"page": {"2"}}, base, 12)
	if q.Live != 14 || q.High != 1 || q.Workloads != 13 || q.Nodes != 1 || q.Namespaces != 1 || len(q.Rows) != 1 || q.Rows[0].Rank != 13 || q.Next != "" {
		t.Fatalf("unexpected queue: %+v", q)
	}
	for _, link := range []string{q.Prev, q.NodeURL, q.NamespaceURL} {
		u, err := url.Parse(link)
		if err != nil || u.Query().Get("cluster") != "demo/test" || u.Query().Get("q") != "a b" {
			t.Fatalf("lost scope in %q", link)
		}
	}
	empty := queueFor(nil, issues, nil, url.Values{"tab": {"namespaces"}, "page": {"99"}}, base, 12)
	if len(empty.Rows) != 0 || empty.Page != 1 || empty.Tab != "namespaces" {
		t.Fatalf("unexpected empty state: %+v", empty)
	}
}
func TestRoomLinksAndCopiedContext(t *testing.T) {
	const ctx = "lab's cluster"
	if got := scopedRoomCommand("kubectl get pods", ctx); got != "kubectl get pods --context='lab'\\''s cluster'" {
		t.Errorf("command %q", got)
	}
	stats := warRoomStatsFor([]warRoomIssue{{Type: "crash_loop", Resource: "pod-a", Namespace: "ns", IncidentFirstSeen: time.Now().Add(-time.Hour)}}, ctx)
	u, err := url.Parse(stats.oldestHref)
	if err != nil || u.Query().Get("cluster") != ctx {
		t.Errorf("oldest link %q", stats.oldestHref)
	}
}
