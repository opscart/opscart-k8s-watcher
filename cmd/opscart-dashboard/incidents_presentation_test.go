package main

import (
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestIncidentsPresentationContracts(t *testing.T) {
	srv, fx := newIncidentFixture(t, "prod")
	crash := podIncident("shop", "api-7d9f8c6b5-aaaaa", store.IssueCrashLoop, "critical")
	probe := podIncident("shop", "api-7d9f8c6b5-bbbbb", store.IssueProbeFailure, "high")
	upsertIncidents(t, fx.db, "prod", crash, probe)
	reopenIncident(t, fx, "prod", probe, crash)
	setReporting(srv, "prod", scanWith(time.Now(), nil), time.Now())

	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	for _, want := range []string{
		`data-severity="critical"`,                    // severity accent on the group
		`class="ir-status ir-status-Active tone-bad"`, // status pills, separate from severity
		`class="ir-status ir-status-Reopened tone-warn"><svg`,
		`title="Copy link"`, `aria-label="Copy incident link for api CrashLoopBackOff"`,
		`open incident records</span>`, `Why counts differ`, `<details class="ir-why">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("grouped view missing %q", want)
		}
	}
	if strings.Contains(body, "matching the search and filters") {
		t.Error("unfiltered open-record count is labelled as filtered")
	}
	if strings.Contains(body, `class="ir-sub"`) {
		t.Error("introductory subtitle should be gone from the compact header")
	}

	// The strip's record count follows search and scope filters, and says so;
	// status filters do not narrow it (CountRegistry ignores them).
	_, body = getIncidents(t, srv, "/incidents?cluster=prod&q=api")
	if !strings.Contains(body, "matching the search and filters") {
		t.Error("filtered open-record count is not labelled as filtered")
	}
	_, body = getIncidents(t, srv, "/incidents?cluster=prod&status=all")
	if strings.Contains(body, "matching the search and filters") {
		t.Error("status filter does not narrow the open-record count but was labelled as filtered")
	}
}
