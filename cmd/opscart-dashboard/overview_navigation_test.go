package main

import (
	"html"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestOverviewActivityTargets(t *testing.T) {
	const cluster = "dev/one & two"
	events := []store.RecentEvent{
		{Resource: "api", Namespace: "orders", IssueType: "crash_loop", Fingerprint: "orders/Deployment/api/crash_loop", EventReason: "RestartMilestone"},
		{Resource: "api", Namespace: "users", IssueType: "crash_loop", Fingerprint: "users/Deployment/api/crash_loop", EventReason: "RestartMilestone"},
		{Resource: "worker-1", Namespace: "cluster", IssueType: "node_not_ready", Fingerprint: "cluster/Node/worker-1/node_not_ready", EventReason: "Resolved"},
		{Resource: "orders", Namespace: "orders", IssueType: "unprotected_namespace", EventReason: "Detected"},
	}
	data := fullyPopulatedOverviewData()
	data.ActiveCtx = cluster
	data.RecentEvents = formatChangeLines(events)
	if len(data.RecentEvents) != len(events) {
		t.Fatal("milestones for unrelated workloads were merged")
	}
	var out strings.Builder
	if err := getOverviewTmpl().Execute(&out, data); err != nil {
		t.Fatal(err)
	}
	for i, line := range data.RecentEvents {
		link := line.InvestigationLink(cluster)
		if !strings.Contains(html.UnescapeString(out.String()), `href="`+link+`#incident-timeline"`) {
			t.Errorf("missing activity link %s", link)
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if u.Path != "/investigate" || q.Get("cluster") != cluster || q.Get("type") != events[i].IssueType {
			t.Errorf("wrong scope %s", link)
		}
		if i < 2 && (q.Get("pod") != "api" || q.Get("ns") != events[i].Namespace) ||
			i == 2 && q.Get("node") != "worker-1" ||
			i == 3 && (q.Get("ns") != "orders" || q.Has("pod")) {
			t.Errorf("wrong resource %s", link)
		}
	}
}

func TestOverviewMissingObservations(t *testing.T) {
	data := buildOverviewData(&clusterScan{}, "dev", []string{"dev"}, nil, time.Now())
	var out strings.Builder
	if err := getOverviewTmpl().Execute(&out, data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Activity unavailable.", `data-ts="0"`, "— nodes", "— pods", "— security findings", "— resources for review"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestOverviewTriageScope(t *testing.T) {
	scan := &clusterScan{PodWorkloads: map[string]models.WorkloadRef{
		"a/api-a": {Kind: "Deployment", Name: "api"}, "a/api-b": {Kind: "Deployment", Name: "api"}, "b/api-a": {Kind: "Deployment", Name: "api"},
	}}
	rows := []warRoomIssue{
		{Namespace: "b", Resource: "api-a", Severity: "high"},
		{Namespace: "a", Resource: "api-a", Severity: "critical"},
		{Namespace: "a", Resource: "api-b", Severity: "critical"},
		{Namespace: "c", Resource: "ignored", Severity: "medium"},
		{Namespace: "cluster", Resource: "retained", IsNode: true, Severity: "high"},
		{Namespace: "b", Type: "unprotected_namespace", Resource: "namespace", Severity: "high"},
	}
	got := overviewImpact(scan, rows)
	if got.High != 2 || got.Workloads != 2 || len(got.Affected) != 2 || got.Affected[0] != (affectedNamespace{"a", 2, 0}) || got.Affected[1] != (affectedNamespace{"b", 0, 2}) {
		t.Fatalf("impact: %+v", got)
	}
}
