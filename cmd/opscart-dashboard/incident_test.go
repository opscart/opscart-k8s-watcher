package main

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func TestIncidentsUseWorkloadIdentity(t *testing.T) {
	srv, db := newIncidentServer(t, "opscart")
	upsertIncidents(t, db, "opscart",
		podIncident("payments", "fraud-detection-7cddf79d98-jxmtx", store.IssueCrashLoop, "critical"),
		podIncident("monitoring", "namespace", store.IssueIdleNamespace, "high"),
	)
	_, body := getIncidents(t, srv, "/incidents?cluster=opscart")
	for _, want := range []string{
		">Resource</a></th>", ">By resource</a>",
		">fraud-detection</span>",
		"fraud-detection-7cddf79d98-jxmtx",
		"CrashLoopBackOff",
		">monitoring</span>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered incidents page missing %q", want)
		}
	}
	links := strings.Join(investigateLinks(body), " ")
	if strings.Contains(body, "cluster=current-context") {
		t.Error("rendered incidents page leaked current-context into a URL")
	}
	if strings.Contains(links, "pod=namespace") {
		t.Error("namespace incident link included a synthetic pod parameter")
	}
	if !strings.Contains(links, "ns=monitoring&type=idle_namespace") {
		t.Error("namespace incident link omitted namespace")
	}
	if !strings.Contains(links, "pod=fraud-detection-7cddf79d98-jxmtx") {
		t.Error("workload incident link omitted the Focus Pod")
	}
}
