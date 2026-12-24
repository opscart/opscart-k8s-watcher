package main

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestIncidentSummaryCountsMixedSeverities(t *testing.T) {
	srv, fx := newIncidentFixture(t, "prod")
	var open []store.IncidentData
	for i, sev := range []string{"critical", "critical", "high", "medium", "medium"} {
		open = append(open, podIncident("apps", fmt.Sprintf("svc%d-0", i), store.IssueCrashLoop, sev))
	}
	gone := podIncident("apps", "old-0", store.IssueCrashLoop, "critical")
	upsertIncidents(t, fx.db, "prod", append(open, gone)...)
	reopenIncident(t, fx, "prod", gone, open...)
	resolved := podIncident("apps", "done-0", store.IssueOOMKilled, "high")
	upsertScan(t, fx.db, "prod", "done", resolved)
	upsertScan(t, fx.db, "prod", "after", append(open, gone)...)
	resolveMissing(t, fx.db, "prod", "after")
	raw, err := sql.Open("sqlite", fx.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE incidents SET absent_since = absent_since - 3600 WHERE resource = 'done-0'`); err != nil {
		t.Fatal(err)
	}
	resolveMissing(t, fx.db, "prod", "after")

	_, body := getIncidents(t, srv, "/incidents?cluster=prod&severity=medium")
	for _, want := range []string{
		"<strong>6</strong>Open incidents", `<strong class="bad">3</strong>Critical open`,
		`<strong class="warn">1</strong>High open`, "<strong>1</strong>Resolved",
		"<b>2</b> matching incident records",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("summary missing %q", want)
		}
	}
}

func TestIncidentTrendApplicabilityRendering(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod",
		podIncident("apps", "api-0", store.IssueCrashLoop, "critical"),
		podIncident("monitoring", "namespace", store.IssueUnprotectedNamespace, "high"),
	)
	_, body := getIncidents(t, srv, "/incidents?cluster=prod&view=incident")
	if strings.Count(body, "→ stable") != 1 {
		t.Fatalf("stable restart trend must render once, for the restart-backed finding only")
	}
	if !strings.Contains(body, "No restart trend for this record.") {
		t.Fatal("non-applicable trend lacks accessible explanation")
	}
}

func TestWarRoomCanonicalFilterQuery(t *testing.T) {
	got, changed := canonicalWarRoomQuery(map[string][]string{
		"cluster": {"real-context"}, "q": {""}, "severity": {""}, "type": {""}, "limit": {"9"},
	})
	if !changed || got.Encode() != "cluster=real-context" {
		t.Fatalf("canonical query = %q, changed=%v", got.Encode(), changed)
	}
}

func TestNamespaceInvestigationUsesEvaluateWording(t *testing.T) {
	hints := investigationHints("unprotected_namespace", "", 0, nil, "monitoring")
	if len(hints) == 0 || hints[0].Title != "Evaluate a default-deny NetworkPolicy" {
		t.Fatalf("unexpected first hint: %+v", hints)
	}
	if hints[0].Command != "kubectl get networkpolicies -n 'monitoring'" {
		t.Fatalf("read-only command changed: %q", hints[0].Command)
	}
}
