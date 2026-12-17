package main

import (
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

type incidentFixture struct {
	path string
	db   *store.SQLiteStore
}

func newIncidentServer(t *testing.T, clusters ...string) (*server, *store.SQLiteStore) {
	srv, fx := newIncidentFixture(t, clusters...)
	return srv, fx.db
}

func newIncidentFixture(t *testing.T, clusters ...string) (*server, incidentFixture) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "incidents.db")
	db, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return newServer(clusters, db, 0, true), incidentFixture{path: path, db: db}
}

func upsertIncidents(t *testing.T, db store.Store, cluster string, incidents ...store.IncidentData) {
	t.Helper()
	upsertScan(t, db, cluster, "scan", incidents...)
}

// upsertScan records one scan; ResolveMissing(cluster, scanID) then treats
// every open record not in it as absent.
func upsertScan(t *testing.T, db store.Store, cluster, scanID string, incidents ...store.IncidentData) {
	t.Helper()
	if err := db.UpsertIncidents(cluster, scanID, incidents); err != nil {
		t.Fatal(err)
	}
}

func resolveMissing(t *testing.T, db store.Store, cluster, scanID string) {
	t.Helper()
	if _, err := db.ResolveMissing(cluster, scanID); err != nil {
		t.Fatal(err)
	}
}

func podIncident(ns, pod, issue, severity string) store.IncidentData {
	return store.IncidentData{Fingerprint: store.WorkloadFingerprintForPod(ns, pod, issue), Namespace: ns,
		Resource: pod, IssueType: issue, Severity: severity, DetailsJSON: `{"message":"secret-token-xyz"}`}
}

// setReporting publishes scan as cluster's current, trustworthy state.
func setReporting(srv *server, cluster string, scan *clusterScan, completed time.Time) {
	srv.states[cluster] = &dashboardState{ctx: cluster, db: srv.db, scan: scan,
		observation: scanObservation{CompletedAt: completed}}
}

// reopenIncident drives inc through a genuine resolution outside the flap
// window and back, using the store's real write path. Only timestamps are
// shifted (absence start and journal), as the store's own tests do.
func reopenIncident(t *testing.T, fx incidentFixture, cluster string, inc store.IncidentData, others ...store.IncidentData) {
	t.Helper()
	raw, err := sql.Open("sqlite", fx.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	shift := func(query string) {
		if _, err := raw.Exec(query, cluster, inc.Fingerprint); err != nil {
			t.Fatal(err)
		}
	}
	upsertScan(t, fx.db, cluster, "reopen-absent", others...)
	resolveMissing(t, fx.db, cluster, "reopen-absent")
	shift(`UPDATE incidents SET absent_since = absent_since - 3600 WHERE cluster=? AND fingerprint=?`)
	resolveMissing(t, fx.db, cluster, "reopen-absent")
	shift(`UPDATE incident_events SET occurred_at = occurred_at - 7200
		WHERE incident_id = (SELECT id FROM incidents WHERE cluster=? AND fingerprint=?)`)
	upsertScan(t, fx.db, cluster, "reopen-back", append(others, inc)...)
}

func getIncidents(t *testing.T, srv *server, target string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.withStaleNotice(http.HandlerFunc(srv.handleIncidentsPage)).ServeHTTP(rec,
		httptest.NewRequest(http.MethodGet, target, nil))
	return rec.Code, rec.Body.String()
}

var (
	investigateLinkRE = regexp.MustCompile(`class="ir-primary" href="([^"]+)"`)
	timelineLinkRE    = regexp.MustCompile(`class="ir-timeline" href="([^"]+)"`)
)

func timelineLinks(body string) []string {
	var out []string
	for _, m := range timelineLinkRE.FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func investigateLinks(body string) []string {
	var out []string
	for _, m := range investigateLinkRE.FindAllStringSubmatch(body, -1) {
		out = append(out, html.UnescapeString(m[1]))
	}
	return out
}

func TestIncidentsGroupedViewKeepsEachFindingsIdentity(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod",
		podIncident("shop", "api-7d9f8c6b5-aaaaa", store.IssueCrashLoop, "critical"),
		podIncident("shop", "api-7d9f8c6b5-bbbbb", store.IssueProbeFailure, "high"),
	)
	code, body := getIncidents(t, srv, "/incidents?cluster=prod")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if strings.Count(body, `class="ir-group`) != 1 {
		t.Fatal("one workload with two classifications must be one group")
	}
	links := investigateLinks(body)
	want := []string{
		"/investigate?cluster=prod&from=incidents&ns=shop&pod=api-7d9f8c6b5-aaaaa&type=crash_loop",
		"/investigate?cluster=prod&from=incidents&ns=shop&pod=api-7d9f8c6b5-bbbbb&type=probe_failure",
	}
	if strings.Join(links, " ") != strings.Join(want, " ") {
		t.Fatalf("investigate links = %v, want %v", links, want)
	}
	for _, w := range []string{"CrashLoopBackOff", "Probe Failure", "#incident-timeline", "Copy link",
		"Search workload, pod, namespace or finding", "Focus pod"} {
		if !strings.Contains(body, w) {
			t.Errorf("grouped view missing %q", w)
		}
	}
	for _, banned := range []string{"INC-", "incident ID", "Date.now", "secret-token-xyz"} {
		if strings.Contains(body, banned) {
			t.Errorf("grouped view exposes %q", banned)
		}
	}
}

func TestIncidentsExpansionIsAccessibleAndKeptInURL(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod", podIncident("shop", "api-0", store.IssueCrashLoop, "critical"))
	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	id := regexp.MustCompile(`aria-controls="(g[0-9a-f]{16})"`).FindStringSubmatch(body)
	if id == nil || !strings.Contains(body, `<tr class="ir-detail" id="`+id[1]+`"`) {
		t.Fatal("disclosure button does not control its findings row")
	}
	if !strings.Contains(body, `aria-expanded="false"`) || !strings.Contains(body, `aria-describedby="ir-recurring-ctx"`) ||
		!strings.Contains(body, `id="ir-recurring-ctx"`) {
		t.Fatal("expansion state or recurring help is not exposed to assistive technology")
	}
	_, body = getIncidents(t, srv, "/incidents?cluster=prod&open="+id[1])
	if !strings.Contains(body, `class="ir-group expanded"`) || !strings.Contains(body, `aria-expanded="true"`) {
		t.Fatal("open= did not restore the expanded group")
	}
}

func TestIncidentsByIncidentView(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod",
		podIncident("shop", "api-0", store.IssueCrashLoop, "critical"),
		podIncident("mon", "namespace", store.IssueUnprotectedNamespace, "high"),
	)
	_, body := getIncidents(t, srv, "/incidents?cluster=prod&view=incident&status=all")
	for _, w := range []string{"Classification", "Reopens", "Restarts", "Unprotected Namespace", "Namespace-level finding"} {
		if !strings.Contains(body, w) {
			t.Errorf("incident view missing %q", w)
		}
	}
	if strings.Contains(body, "recovered in") {
		t.Error("incident view derives recovery duration from first/last seen")
	}
	if strings.Count(body, "No restart trend for this record.") < 1 {
		t.Error("non-restart finding lacks an explained empty trend")
	}
}

func TestIncidentsAllClustersScope(t *testing.T) {
	srv, fx := newIncidentFixture(t, "east", "west")
	pod := "api-7d9f8c6b5-aaaaa"
	upsertIncidents(t, fx.db, "east", podIncident("shop", pod, store.IssueCrashLoop, "critical"))
	upsertIncidents(t, fx.db, "west", podIncident("shop", pod, store.IssueCrashLoop, "critical"))
	now := time.Now()
	setReporting(srv, "east", scanWith(now, []analyzer.StalePod{crashPod(pod, "CrashLoopBackOff")}), now)
	setReporting(srv, "west", scanWith(now, nil), now.Add(-2*staleAfter))

	code, body := getIncidents(t, srv, "/incidents?scope=all")
	if code != http.StatusOK || strings.Contains(body, `data-availability="Stale"`) {
		t.Fatalf("status %d; aggregated view must not carry one cluster's stale banner", code)
	}
	if strings.Count(body, `class="ir-group`) != 2 || !strings.Contains(body, ">Cluster</a></th>") {
		t.Fatal("same workload in two clusters must be two rows with a Cluster column")
	}
	links := strings.Join(investigateLinks(body), " ")
	if !strings.Contains(links, "cluster=east") || !strings.Contains(links, "cluster=west") {
		t.Fatalf("links do not each name one cluster: %s", links)
	}
	for _, w := range []string{"1 of 2 clusters reporting", "across 1 reporting cluster", "Retained",
		`href="/incidents?scope=all"`, `href="/incidents?cluster=west"`, "Observed in the latest scan",
		"The cluster is not reporting"} {
		if !strings.Contains(body, w) {
			t.Errorf("all-clusters view missing %q", w)
		}
	}
	for _, bad := range []string{"/incidents?scope=all&cluster=east", "/incidents?cluster=nope"} {
		if code, _ := getIncidents(t, srv, bad); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, code)
		}
	}
}

func TestIncidentsRecurringFilter(t *testing.T) {
	srv, fx := newIncidentFixture(t, "prod")
	flaky := podIncident("shop", "cart-0", store.IssueCrashLoop, "critical")
	steady := podIncident("shop", "web-0", store.IssueCrashLoop, "critical")
	upsertIncidents(t, fx.db, "prod", flaky, steady)
	reopenIncident(t, fx, "prod", flaky, steady)

	_, body := getIncidents(t, srv, "/incidents?cluster=prod&recurring=1")
	if strings.Count(body, `class="ir-group`) != 1 || !strings.Contains(body, "cart-0") || strings.Contains(body, ">web-0<") {
		t.Fatal("recurring filter must keep only the genuinely reopened workload")
	}
	for _, w := range []string{"↻ 1 recurring", `data-label="Reopens" class="ir-num">1<`, "Reopened</span>", "15-minute flap window"} {
		if !strings.Contains(body, w) {
			t.Errorf("recurring view missing %q", w)
		}
	}
}

func TestIncidentsStaleClusterPresentation(t *testing.T) {
	srv, db := newIncidentServer(t, "prod", "other")
	upsertIncidents(t, db, "prod", podIncident("shop", "api-0", store.IssueCrashLoop, "critical"))
	setReporting(srv, "prod", scanWith(time.Now(), nil), time.Now().Add(-2*staleAfter))
	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	for _, w := range []string{`data-availability="Stale"`, "No cluster in this view is currently reporting",
		"Retained", "current state is unknown", "Last successful scan <time"} {
		if !strings.Contains(body, w) {
			t.Errorf("stale presentation missing %q", w)
		}
	}
	if strings.Contains(body, "live critical finding") {
		t.Error("stale cluster's findings were presented as live")
	}
}

func TestIncidentsFocusPodEvidence(t *testing.T) {
	srv, fx := newIncidentFixture(t, "prod")
	live := podIncident("shop", "api-7d9f8c6b5-aaaaa", store.IssueCrashLoop, "critical")
	gone := podIncident("shop", "old-7d9f8c6b5-bbbbb", store.IssueCrashLoop, "critical")
	upsertIncidents(t, fx.db, "prod", live, gone)
	now := time.Now()
	setReporting(srv, "prod", scanWith(now, []analyzer.StalePod{crashPod(live.Resource, "CrashLoopBackOff")}), now)

	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	if !strings.Contains(body, "Observed in the latest scan.") || !strings.Contains(body, "Not observed in the latest scan") {
		t.Fatal("focus pod evidence does not distinguish observed and retained pods")
	}
	upsertScan(t, fx.db, "prod", "later", live)
	resolveMissing(t, fx.db, "prod", "later")
	raw, err := sql.Open("sqlite", fx.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE incidents SET absent_since = absent_since - 3600 WHERE resource = ?`, gone.Resource); err != nil {
		t.Fatal(err)
	}
	resolveMissing(t, fx.db, "prod", "later")
	_, body = getIncidents(t, srv, "/incidents?cluster=prod&status=resolved")
	if !strings.Contains(body, "It may no longer exist") || !strings.Contains(body, "old-7d9f8c6b5-bbbbb") {
		t.Fatal("resolved incident whose pod is gone lacks a historical focus state")
	}
}

func TestIncidentsNodeAndNamespaceRoutes(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod",
		podIncident("mon", "namespace", store.IssueUnprotectedNamespace, "high"),
		store.IncidentData{Fingerprint: "cluster/Node/worker-1/Ready", Resource: "worker-1",
			IssueType: "Ready", Severity: "critical", DetailsJSON: `{}`},
	)
	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	links := strings.Join(investigateLinks(body), " ")
	for _, w := range []string{"/investigate?cluster=prod&from=incidents&ns=mon&type=unprotected_namespace",
		"/investigate?cluster=prod&from=incidents&node=worker-1&type=Ready"} {
		if !strings.Contains(links, w) {
			t.Errorf("missing route %s in %s", w, links)
		}
	}
	if strings.Contains(links, "pod=namespace") || strings.Contains(links, "pod=worker-1") {
		t.Error("node or namespace incident routed as a pod")
	}
	for _, w := range []string{">Node</span>", ">Namespace</span>", "Cluster-scoped"} {
		if !strings.Contains(body, w) {
			t.Errorf("resource groups missing %q", w)
		}
	}
	_, body = getIncidents(t, srv, "/incidents?cluster=prod&resource=node")
	if links := strings.Join(investigateLinks(body), " "); strings.Contains(links, "unprotected_namespace") ||
		!strings.Contains(links, "node=worker-1") {
		t.Error("resource scope filter leaked namespace incidents")
	}
}

func TestIncidentsNamespaceFilterListsEveryNamespace(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	var batch []store.IncidentData
	for i := 0; i < 230; i++ {
		batch = append(batch, podIncident(fmt.Sprintf("ns-%03d", i), "api-0", store.IssueCrashLoop, "high"))
	}
	upsertIncidents(t, db, "prod", batch...)
	_, body := getIncidents(t, srv, "/incidents?cluster=prod")
	if !strings.Contains(body, `<option value="ns-229"`) || !strings.Contains(body, `<option value="ns-000"`) {
		t.Fatal("namespace filter is truncated")
	}
	if !strings.Contains(body, "Showing 1–25 of 230 resources") || !strings.Contains(body, "page=2") {
		t.Fatal("grouped pagination missing")
	}
}

func TestIncidentsDatabaseErrorIsNotAnEmptyRegistry(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	upsertIncidents(t, db, "prod", podIncident("shop", "api-0", store.IssueCrashLoop, "critical"))
	db.Close()
	code, body := getIncidents(t, srv, "/incidents?cluster=prod")
	if code != http.StatusInternalServerError || !strings.Contains(body, "Incident history could not be read") {
		t.Fatalf("status %d; database failure not reported", code)
	}
	if strings.Contains(body, "No open incidents") || strings.Contains(body, "Export CSV") {
		t.Fatal("database failure rendered as a healthy empty registry")
	}

	disabled := newServer([]string{"prod"}, store.NullStore{}, 0, false)
	_, body = getIncidents(t, disabled, "/incidents")
	if !strings.Contains(body, "Incident history unavailable") || !strings.Contains(body, "not the same as having no incidents") {
		t.Fatal("disabled persistence not distinguished from an empty history")
	}
}

func TestIncidentsQueryURLState(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet,
		"/incidents?cluster=prod&view=incident&q=api&ns=shop&type=CrashLoopBackOff&severity=high&status=all&recurring=1&resource=workload&sort=reopens&dir=asc&page=3", nil)
	q := parseIncidentsQuery(req.URL.Query(), false, "prod")
	want := "/incidents?cluster=prod&dir=asc&ns=shop&page=3&q=api&recurring=1&resource=workload&severity=high&sort=reopens&status=all&type=crash_loop&view=incident"
	if q.Href() != want {
		t.Fatalf("round trip = %s\nwant        %s", q.Href(), want)
	}
	if got := q.SortHref("reopens"); !strings.Contains(got, "dir=desc") || strings.Contains(got, "page=") {
		t.Errorf("SortHref = %s; want toggled direction on page 1", got)
	}
	if got := q.PageHref(4); !strings.Contains(got, "page=4") || !strings.Contains(got, "q=api") {
		t.Errorf("PageHref dropped filters: %s", got)
	}
	if got := q.MetricHref("open", "critical"); !strings.Contains(got, "severity=critical") || strings.Contains(got, "status=") {
		t.Errorf("MetricHref = %s", got)
	}
	if got := q.ClearHref(); got != "/incidents?cluster=prod&view=incident" {
		t.Errorf("ClearHref = %s", got)
	}
	bad := parseIncidentsQuery(httptest.NewRequest(http.MethodGet, "/incidents?sort=drop&severity=x&status=y&view=z&page=-2", nil).URL.Query(), true, "")
	if bad.Href() != "/incidents?scope=all" {
		t.Errorf("invalid values not defaulted: %s", bad.Href())
	}
}

func TestIncidentsKeepWorkloadNamedNamespaceApartFromNamespaceFinding(t *testing.T) {
	srv, db := newIncidentServer(t, "prod", "qa")
	collide := []store.IncidentData{
		podIncident("shop", "namespace-7d9f8c6b5-aaaaa", store.IssueCrashLoop, "critical"),
		podIncident("shop", "namespace", store.IssueUnprotectedNamespace, "high"),
	}
	upsertIncidents(t, db, "prod", collide...)
	upsertIncidents(t, db, "qa", collide...)

	_, body := getIncidents(t, srv, "/incidents?cluster=prod&ns=shop")
	ids := regexp.MustCompile(`aria-controls="(g[0-9a-f]{16})"`).FindAllStringSubmatch(body, -1)
	if len(ids) != 2 || ids[0][1] == ids[1][1] {
		t.Fatalf("want two groups with distinct ids, got %v", ids)
	}
	for _, id := range ids {
		_, opened := getIncidents(t, srv, "/incidents?cluster=prod&ns=shop&open="+id[1])
		if strings.Count(opened, `class="ir-group expanded"`) != 1 {
			t.Fatalf("open=%s expanded %d groups", id[1], strings.Count(opened, `class="ir-group expanded"`))
		}
	}
	_, all := getIncidents(t, srv, "/incidents?scope=all")
	if n := strings.Count(all, `class="ir-group`); n != 4 {
		t.Fatalf("all clusters shows %d groups, want 4", n)
	}
	if !strings.Contains(all, "<b>2</b> affected workloads") || !strings.Contains(all, "<b>2</b> node or namespace resources") {
		t.Fatal("distinct resource counts merged the colliding identities")
	}
}

var (
	metricRE   = regexp.MustCompile(`(?s)<a href="([^"]+)"[^>]*>\s*<svg[^>]*>.*?</svg>\s*<span><strong[^>]*>(\d+)</strong>([A-Za-z ]+)</span></a>`)
	matchingRE = regexp.MustCompile(`<b>(\d+)</b> matching incident record`)
)

// Each summary metric's displayed count equals the records its link shows,
// even when severity, status and recurrence filters are active.
func TestIncidentMetricClicksMatchTheirCounts(t *testing.T) {
	srv, fx := newIncidentFixture(t, "prod")
	recurring := podIncident("shop", "cart-0", store.IssueCrashLoop, "critical")
	others := []store.IncidentData{
		podIncident("shop", "web-0", store.IssueCrashLoop, "critical"),
		podIncident("shop", "api-0", store.IssueProbeFailure, "high"),
		podIncident("blog", "feed-0", store.IssueCrashLoop, "critical"),
	}
	done := podIncident("shop", "done-0", store.IssueOOMKilled, "high")
	upsertScan(t, fx.db, "prod", "s1", append(others, recurring, done)...)
	reopenIncident(t, fx, "prod", recurring, others...)
	resolveDone(t, fx, "prod", done, append(others, recurring)...)

	for _, start := range []string{
		"/incidents?cluster=prod&ns=shop&recurring=1",
		"/incidents?cluster=prod&ns=shop&severity=high&status=resolved&view=incident",
	} {
		_, body := getIncidents(t, srv, start)
		metrics := metricRE.FindAllStringSubmatch(body, -1)
		if len(metrics) != 4 {
			t.Fatalf("%s: found %d metrics", start, len(metrics))
		}
		want := map[string]string{"Open incidents": "3", "Critical open": "2", "High open": "1", "Resolved": "1"}
		for _, m := range metrics {
			href, count, label := html.UnescapeString(m[1]), m[2], m[3]
			if want[label] != count {
				t.Errorf("%s: %s shows %s, want %s", start, label, count, want[label])
			}
			if strings.Contains(href, "recurring=") || !strings.Contains(href, "ns=shop") {
				t.Errorf("%s: %s link %s must clear recurrence and keep other filters", start, label, href)
			}
			_, after := getIncidents(t, srv, href)
			got := matchingRE.FindStringSubmatch(after)
			if got == nil || got[1] != count {
				t.Errorf("%s: clicking %s (%s) matched %v records, metric said %s", start, label, href, got, count)
			}
		}
	}
}

// resolveDone resolves inc for good: absent past the resolution delay.
func resolveDone(t *testing.T, fx incidentFixture, cluster string, inc store.IncidentData, present ...store.IncidentData) {
	t.Helper()
	upsertScan(t, fx.db, cluster, "resolve-"+inc.Resource, present...)
	resolveMissing(t, fx.db, cluster, "resolve-"+inc.Resource)
	raw, err := sql.Open("sqlite", fx.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE incidents SET absent_since = absent_since - 3600
		WHERE cluster=? AND fingerprint=?`, cluster, inc.Fingerprint); err != nil {
		t.Fatal(err)
	}
	resolveMissing(t, fx.db, cluster, "resolve-"+inc.Resource)
}
