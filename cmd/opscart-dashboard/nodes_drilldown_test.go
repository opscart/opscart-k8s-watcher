package main

import (
	"html"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
)

func TestNodeWorkloadsPrioritizeFindingsAndKeepIdentity(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure?open=alpha-n02")
	chunk := nodeGroups(body)[1][0]
	order := []string{"token-service", "checkout-api", "inventory-api"}
	last := -1
	for _, name := range order {
		i := strings.Index(chunk, `<span class="nd-wl">`+name)
		if i <= last {
			t.Fatalf("%s out of order (critical, then high, then no finding)", name)
		}
		last = i
	}
	for _, want := range []string{"Showing 3 of 20 pods", "Deployment · token-service-5c6b-q2",
		"34,409", "17,414", "View pod"} {
		if !strings.Contains(chunk, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(chunk, "batch-1") || strings.Contains(chunk, "pending-1") {
		t.Fatal("completed and unscheduled pods must not be listed on the node")
	}
}

var investigateLink = regexp.MustCompile(`href="(/investigate\?[^"]*)"`)

func investigateQueries(t *testing.T, body string) []url.Values {
	t.Helper()
	var out []url.Values
	for _, m := range investigateLink.FindAllStringSubmatch(body, -1) {
		v, err := url.ParseQuery(strings.SplitN(html.UnescapeString(m[1]), "?", 2)[1])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

func TestNodeWorkloadInvestigateLinksTargetExactPodIssueAndCluster(t *testing.T) {
	_, body := fxGet(t, fleetServer(), "/infrastructure?scope=all&open=alpha-n02&open_cluster=alpha")
	want := map[string]string{"token-service-5c6b-q2": "crash_loop", "checkout-api-7d9f-x1": "probe_failure"}
	got := map[string]string{}
	for _, v := range investigateQueries(t, nodeGroups(body)[1][0]) {
		if v.Get("cluster") != "alpha" {
			t.Fatalf("link must name its source cluster: %v", v)
		}
		got[v.Get("pod")] = v.Get("type")
		if v.Get("ns") == "" {
			t.Fatalf("namespace missing: %v", v)
		}
	}
	for pod, typ := range want {
		if got[pod] != typ {
			t.Errorf("pod %s: type %q, want %q (links %v)", pod, got[pod], typ, got)
		}
	}
}

func TestNodeWorkloadMultipleFindingsMissingOwnerAndStatefulSet(t *testing.T) {
	multi := fxPod("data", "db-1", "n1", corev1.PodRunning, 5, false)
	orphan := fxPod("jobs", "adhoc-run", "n1", corev1.PodPending, 0, false)
	scan := fxScan([]*corev1.Node{fxNode("n1")}, nil, []*corev1.Pod{multi, orphan})
	scan.own("StatefulSet", "db", multi)
	scan.zombie(multi, "CrashLoopBackOff")
	scan.zombie(multi, "ProbeFailure")
	srv := fxServer(map[string]*clusterScan{"alpha": scan}, "alpha")
	_, body := fxGet(t, srv, "/infrastructure?open=n1")
	for _, want := range []string{
		`<span class="nd-wl">db-1</span><small>StatefulSet db</small>`, "+1 more finding",
		`<span class="nd-wl">adhoc-run</span><small>No mapped workload</small>`, "Pending", "0 of 1 containers ready",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(body, "Investigate <span") < 2 {
		t.Fatal("each finding needs its own investigate link")
	}
}

func TestNodeViewPodShowsSnapshotWithoutInventingIncident(t *testing.T) {
	_, body := fxGet(t, singleServer(), "/infrastructure?open=alpha-n02")
	if !strings.Contains(body, "Snapshot from the latest scan. No finding is reported for this pod.") ||
		!strings.Contains(body, `aria-label="View pod inventory-api-6b8d-z3"`) {
		t.Fatal("pods without findings need inline snapshot details")
	}
}

func TestNodePodsDrilldownSearchPaginationAndCluster(t *testing.T) {
	srv := fleetServer()
	code, body := fxGet(t, srv, "/infrastructure/node-pods?cluster=alpha&node=alpha-n02&fragment=1")
	if code != 200 || strings.Contains(body, "<html") || !strings.Contains(body, "Showing 1–20 of 20 pods") {
		t.Fatalf("fragment (%d): %.200s", code, body)
	}
	_, searched := fxGet(t, srv, "/infrastructure/node-pods?cluster=alpha&node=alpha-n02&q=token&fragment=1")
	if !strings.Contains(searched, "token-service") || strings.Contains(searched,
		"checkout-api") || !strings.Contains(searched, "(of 20)") {
		t.Fatal("search must filter this node's pods")
	}
	_, page2 := fxGet(t, srv, "/infrastructure/node-pods?cluster=alpha&node=alpha-n01&page=2&fragment=1")
	if !strings.Contains(page2, "Showing 21–22 of 22") {
		t.Fatalf("pagination wrong: %s", page2)
	}
	_, full := fxGet(t, srv, "/infrastructure/node-pods?cluster=beta&node=shared-node")
	if !strings.Contains(full, "<html") || !strings.Contains(full,
		"Pods on shared-node") || strings.Contains(full, "alpha-n02") {
		t.Fatal("no-JS page must be a complete page for exactly one cluster's node")
	}
}

func TestNodePodsDrilldownResolvesOnlyWithinNamedCluster(t *testing.T) {
	srv := fleetServer()
	if code, _ := fxGet(t, srv, "/infrastructure/node-pods?cluster=beta&node=alpha-n02"); code != 404 {
		t.Fatalf("node of another cluster must 404, got %d", code)
	}
	if code, _ := fxGet(t, srv, "/infrastructure/node-pods?cluster=unknown&node=x"); code != 400 {
		t.Fatalf("unknown cluster must be rejected, got %d", code)
	}
	_, a := fxGet(t, srv, "/infrastructure/node-pods?cluster=alpha&node=shared-node&fragment=1")
	_, b := fxGet(t, srv, "/infrastructure/node-pods?cluster=beta&node=shared-node&fragment=1")
	if strings.Contains(a, "shared-node-agent") || !strings.Contains(a,
		"No scheduled Running or Pending pods") {
		t.Fatal("alpha's shared-node has no pods; beta's pods must not leak into it")
	}
	if !strings.Contains(b, "shared-node-agent-00") {
		t.Fatal("beta's shared-node pods missing")
	}
}

func TestNodeRelatedIncidentsAreScopedAndLabelled(t *testing.T) {
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for cluster, data := range map[string][]store.IncidentData{
		"alpha": {
			{Fingerprint: "cluster/Node/alpha-n02/DiskPressure", Resource: "alpha-n02",
				IssueType: "DiskPressure", Severity: "high"},
			{Fingerprint: "cluster/Node/alpha-n01/DiskPressure", Resource: "alpha-n01",
				IssueType: "DiskPressure", Severity: "high"},
			{Fingerprint: "auth/Deployment/token-service/crash_loop", Namespace: "auth",
				Resource: "token-service-5c6b-q2", IssueType: "crash_loop", Severity: "critical"},
			{Fingerprint: "auth/Deployment/other/crash_loop", Namespace: "auth",
				Resource: "elsewhere-pod", IssueType: "crash_loop", Severity: "critical"},
		},
		"beta": {{Fingerprint: "cluster/Node/alpha-n02/DiskPressure", Resource: "alpha-n02",
			IssueType: "DiskPressure", Severity: "high"}},
	} {
		if err := db.UpsertIncidents(cluster, "scan", data); err != nil {
			t.Fatal(err)
		}
	}
	srv := fleetServer()
	srv.db = db
	_, body := fxGet(t, srv, "/infrastructure/node-incidents?cluster=alpha&node=alpha-n02")
	if !strings.Contains(body, "DiskPressure") || !strings.Contains(body, "token-service-5c6b-q2") {
		t.Fatalf("node and currently-placed pod incidents expected")
	}
	for _, bad := range []string{"alpha-n01", "elsewhere-pod"} {
		if strings.Contains(body, bad) {
			t.Errorf("unrelated incident %q listed", bad)
		}
	}
	if !strings.Contains(body, "does not record historical pod placement") {
		t.Fatal("historical attribution limit must be stated")
	}
	links := investigateQueries(t, body)
	if len(links) != 2 {
		t.Fatalf("want 2 investigate links, got %d", len(links))
	}
	for _, v := range links {
		if v.Get("cluster") != "alpha" || v.Get("from") != "incidents" {
			t.Fatalf("investigate link must stay in the source cluster: %v", v)
		}
	}
	_, none := fxGet(t, srv, "/infrastructure/node-incidents?cluster=alpha&node=alpha-n03")
	if !strings.Contains(none, "No recorded incidents are associated with this node") {
		t.Fatal("empty state missing")
	}
	srv.db = nil
	if _, failed := fxGet(t, srv,
		"/infrastructure/node-incidents?cluster=alpha&node=alpha-n02"); !strings.Contains(failed,
		"Incident history is unavailable") {
		t.Fatal("missing history must be explicit, not an empty list")
	}
}

func TestNodeActionLinkValuesAreURLEncoded(t *testing.T) {
	href := nodeDrilldownHref("/infrastructure/node-pods", nodeRow{Cluster: "c&x=1", Name: "n y"})
	v, _ := url.ParseQuery(strings.SplitN(href, "?", 2)[1])
	if v.Get("cluster") != "c&x=1" || v.Get("node") != "n y" || len(v) != 2 {
		t.Fatalf("href = %s", href)
	}
}

func TestNodeConditionRevealKeepsNodeHealthEvidenceAndRoute(t *testing.T) {
	scan := fxAlpha()
	scan.nodeHealth = []models.NodeConditionFinding{{NodeName: "alpha-n03", ConditionType: "MemoryPressure",
		CorrelatedWorkloads: []models.CorrelatedWorkload{{Namespace: "a", Kind: "Deployment",
			Name: "x", PodCount: 3}}}}
	_, body := fxGet(t, fxServer(map[string]*clusterScan{"alpha": scan}, "alpha"),
		"/infrastructure?open=alpha-n03")
	for _, want := range []string{"KubeletHasInsufficientMemory", "memory is low",
		"Last transition: 2026-08-16 11:00:00 UTC",
		"1 workload group · 3 pods currently placed", "not a claim of causation"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	found := false
	for _, v := range investigateQueries(t, body) {
		found = found || (v.Get("node") == "alpha-n03" && v.Get("type") == "MemoryPressure" && v.Get("cluster") == "alpha")
	}
	if !found {
		t.Fatal("node investigation route lost")
	}
}
