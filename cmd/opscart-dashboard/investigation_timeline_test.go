package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

const timelineAnchor = `id="incident-timeline"`

// timelineServer has no live pods: every pod read is a genuine NotFound.
func timelineServer(t *testing.T, clusters ...string) (*server, *store.SQLiteStore) {
	t.Helper()
	srv, db := newIncidentServer(t, clusters...)
	srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) {
		return fake.NewSimpleClientset(), nil
	}
	for _, c := range clusters {
		setReporting(srv, c, scanWith(time.Now(), nil), time.Now())
	}
	return srv, db
}

func investigate(t *testing.T, srv *server, target string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.handleInvestigationPage(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s = %d", target, rec.Code)
	}
	return rec.Body.String()
}

func TestNamespaceInvestigationShowsRetainedTimeline(t *testing.T) {
	srv, db := timelineServer(t, "prod")
	upsertIncidents(t, db, "prod", podIncident("mon", "namespace", store.IssueUnprotectedNamespace, "high"))
	body := investigate(t, srv, "/investigate?cluster=prod&ns=mon&type=unprotected_namespace&from=incidents")
	if !strings.Contains(body, timelineAnchor) || !strings.Contains(body, "unprotected_namespace first detected") {
		t.Fatal("namespace investigation did not load the incident written for the namespace")
	}
}

func TestDeletedPodInvestigationKeepsNoticeAndShowsTimeline(t *testing.T) {
	srv, db := timelineServer(t, "prod")
	pod := "checkout-5d8f7c9b6-xk2lp"
	upsertIncidents(t, db, "prod", podIncident("shop", pod, store.IssueCrashLoop, "critical"))
	body := investigate(t, srv, "/investigate?cluster=prod&ns=shop&pod="+pod+"&type=crash_loop&from=incidents")
	for _, want := range []string{"Pod not found", "Pod no longer exists", "Check current pods in namespace",
		timelineAnchor, "crash_loop first detected"} {
		if !strings.Contains(body, want) {
			t.Errorf("deleted-pod investigation missing %q", want)
		}
	}
}

func TestInvestigationReportsMissingTimelineExplicitly(t *testing.T) {
	srv, _ := timelineServer(t, "prod")
	for _, target := range []string{
		"/investigate?cluster=prod&ns=shop&pod=gone-5d8f7c9b6-xk2lp&type=crash_loop",
		"/investigate?cluster=prod&ns=mon&type=idle_namespace",
	} {
		body := investigate(t, srv, target)
		if !strings.Contains(body, timelineAnchor) || !strings.Contains(body, "No retained incident timeline") {
			t.Errorf("%s: missing history is not stated", target)
		}
	}
}

func TestInvestigationTimelineIsClusterIsolated(t *testing.T) {
	srv, db := timelineServer(t, "prod", "qa")
	pod := "checkout-5d8f7c9b6-xk2lp"
	upsertIncidents(t, db, "qa", podIncident("shop", pod, store.IssueCrashLoop, "critical"),
		podIncident("mon", "namespace", store.IssueUnprotectedNamespace, "high"))
	for _, q := range []string{"ns=shop&pod=" + pod + "&type=crash_loop", "ns=mon&type=unprotected_namespace"} {
		prod := investigate(t, srv, "/investigate?cluster=prod&"+q)
		if strings.Contains(prod, "first detected") || !strings.Contains(prod, "No retained incident timeline") {
			t.Errorf("%s: prod showed qa's history", q)
		}
		if qa := investigate(t, srv, "/investigate?cluster=qa&"+q); !strings.Contains(qa, "first detected") {
			t.Errorf("%s: qa lost its own history", q)
		}
	}
}

// Every registry Timeline link lands on an Evidence page whose timeline
// anchor carries the retained events.
func TestRegistryTimelineLinksReachRetainedHistory(t *testing.T) {
	srv, db := timelineServer(t, "prod")
	upsertIncidents(t, db, "prod",
		podIncident("shop", "checkout-5d8f7c9b6-xk2lp", store.IssueCrashLoop, "critical"),
		podIncident("mon", "namespace", store.IssueUnprotectedNamespace, "high"),
		store.IncidentData{Fingerprint: "cluster/Node/worker-1/DiskPressure", Resource: "worker-1",
			IssueType: "DiskPressure", Severity: "high", DetailsJSON: `{}`},
	)
	_, registry := getIncidents(t, srv, "/incidents?cluster=prod")
	if strings.Contains(registry, "Timeline unavailable") {
		t.Fatal("registry still withholds a timeline that exists")
	}
	links := timelineLinks(registry)
	if len(links) != 3 {
		t.Fatalf("timeline links = %v", links)
	}
	for _, link := range links {
		path, anchor, _ := strings.Cut(link, "#")
		if anchor != "incident-timeline" {
			t.Errorf("%s does not target the timeline anchor", link)
		}
		if body := investigate(t, srv, path); !strings.Contains(body, timelineAnchor) ||
			!strings.Contains(body, "first detected") {
			t.Errorf("%s: no retained timeline at the anchor", link)
		}
	}
}
