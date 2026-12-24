package main

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

type warRoomQueryCounter struct {
	store.Store
	calls int
}

func (c *warRoomQueryCounter) QueryIncidents(store.IncidentFilter) ([]store.IncidentSummary, int, error) {
	c.calls++
	return nil, 0, nil
}

func fleetWarRoomFixture() *server {
	now := time.Now()
	clusters := []string{"east", "west", "all", "stale", "unavailable", "connecting"}
	srv := &server{clusterList: clusters, states: map[string]*dashboardState{}, kubectlContexts: map[string]string{"east": "east", "west": "west", "all": "all"}}
	for _, cluster := range clusters {
		state := &dashboardState{ctx: cluster}
		switch cluster {
		case "east", "west", "all":
			state.scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{{Name: "checkout-0", Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical", RestartCount: 8}}}}
			state.observation.CompletedAt = now
		case "stale":
			state.scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{{Name: "stale-only", Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical"}}}}
			state.observation.CompletedAt = now.Add(-2 * staleAfter)
		case "unavailable":
			state.initFailure = acquisition.FailureUnreachable
		}
		srv.states[cluster] = state
	}
	return srv
}

func fleetWarRoomPage(t *testing.T, srv *server, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.requireConfiguredCluster(http.HandlerFunc(srv.handleWarRoomPage)).ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func TestFleetWarRoomRoutingAndIsolation(t *testing.T) {
	srv := fleetWarRoomFixture()
	rec := fleetWarRoomPage(t, srv, "/warroom?scope=all")
	if rec.Code != http.StatusOK {
		t.Fatalf("aggregate status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"All Clusters", "6 clusters · 3 reporting", "Stale", "Unavailable", "Connecting", `href="/warroom?scope=all"`, `cluster=east`, `cluster=west`, `cluster=all`} {
		if !strings.Contains(body, want) {
			t.Errorf("aggregate missing %q", want)
		}
	}
	if strings.Contains(body, "stale-only") {
		t.Error("stale evidence leaked into current findings")
	}
	if got := strings.Count(body, `class="room-row critical room-fleet-row"`); got != 3 {
		t.Errorf("got %d rows for identical cross-cluster issue, want 3", got)
	}
	if !strings.Contains(body, `>3</div><div class="summary-label">Critical`) {
		t.Error("critical counter does not cover all reporting clusters")
	}
	if got := fleetWarRoomPage(t, srv, "/warroom?cluster=all"); got.Code != http.StatusOK || strings.Contains(got.Body.String(), "room-fleet-row") {
		t.Fatalf("configured cluster named all lost its single-cluster route: %d", got.Code)
	}
	for _, path := range []string{"/warroom?cluster=missing", "/warroom?scope=all&cluster=east", "/warroom?scope=invalid", "/warroom?scope=all&origin=missing", "/warroom?scope=all&unexpected=value"} {
		if got := fleetWarRoomPage(t, srv, path); got.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d", path, got.Code)
		}
	}
}

func TestFleetWarRoomQueriesArePerCluster(t *testing.T) {
	srv := fleetWarRoomFixture()
	counter := &warRoomQueryCounter{}
	srv.db = counter
	if got := fleetWarRoomPage(t, srv, "/warroom?scope=all"); got.Code != http.StatusOK {
		t.Fatal(got.Code)
	}
	if counter.calls != 6 { // node summaries and first-seen enrichment for each reporting cluster
		t.Errorf("database queries = %d, want 6 for three reporting clusters", counter.calls)
	}
}

func TestFleetWarRoomPaginationHasNoCrossPageDuplicates(t *testing.T) {
	srv := fleetWarRoomFixture()
	srv.clusterList = []string{"east", "west"}
	for _, cluster := range srv.clusterList {
		pods := make([]analyzer.StalePod, 15)
		for i := range pods {
			pods[i] = analyzer.StalePod{Name: fmt.Sprintf("pod-%02d", i), Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical"}
		}
		srv.states[cluster].scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: pods}}
	}
	row := regexp.MustCompile(`(?s)class="room-row critical room-fleet-row".*?<b>([^<]+)</b>.*?class="room-cluster" title="([^"]+)"`)
	seen := map[string]bool{}
	for page := 1; page <= 3; page++ {
		body := fleetWarRoomPage(t, srv, fmt.Sprintf("/warroom?scope=all&limit=10&page=%d", page)).Body.String()
		matches := row.FindAllStringSubmatch(body, -1)
		for _, match := range matches {
			key := match[2] + "/" + match[1]
			if seen[key] {
				t.Errorf("duplicate issue %s on page %d", key, page)
			}
			seen[key] = true
		}
	}
	if len(seen) != 30 {
		t.Errorf("pagination found %d unique issues, want 30", len(seen))
	}
}

func TestFleetWarRoomCombinedFiltersAndPagination(t *testing.T) {
	srv := fleetWarRoomFixture()
	path := "/warroom?scope=all&origin=west&ns=payments&severity=critical&q=west&limit=10"
	// A cluster name is searchable even when workload identities collide.
	rec := fleetWarRoomPage(t, srv, path)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	body := rec.Body.String()
	if got := strings.Count(body, `class="room-row critical room-fleet-row"`); got != 1 {
		t.Errorf("filtered rows = %d, want 1", got)
	}
	if !strings.Contains(body, "1 live critical finding") || strings.Contains(body, "3 live critical findings") {
		t.Error("briefing does not match the selected cluster and namespace")
	}
	if !strings.Contains(body, `origin=west`) || !strings.Contains(body, `ns=payments`) {
		t.Error("filters missing from page links")
	}
	if strings.Contains(body, `title="east">east</span>`) {
		t.Error("east issue visible under west filter")
	}
	if got := fleetWarRoomPage(t, srv, "/warroom?scope=all&q=nonexistent"); !strings.Contains(got.Body.String(), "No findings in this queue") {
		t.Error("missing filtered empty state")
	}
	if got := fleetWarRoomPage(t, srv, "/warroom?scope=all&origin=west&ns=other"); !strings.Contains(got.Body.String(), "No findings in this queue") {
		t.Error("namespace filter did not apply")
	}
	if got := fleetWarRoomPage(t, srv, "/warroom?scope=all&page=900"); !strings.Contains(got.Body.String(), `aria-label="Page 1 of 1"`) {
		t.Error("out-of-range page was not clamped")
	}
}

func TestFleetWarRoomAvailabilityRecovery(t *testing.T) {
	srv := fleetWarRoomFixture()
	if body := fleetWarRoomPage(t, srv, "/warroom?scope=all&origin=unavailable").Body.String(); !strings.Contains(body, "unavailable: Unavailable · Current findings unavailable") || !strings.Contains(body, "<strong>—</strong>Total findings") || !strings.Contains(body, "Workloads <b>—</b>") {
		t.Error("unavailable selected cluster was presented as zero findings")
	}
	for _, cluster := range []string{"east", "west", "all"} {
		state := srv.states[cluster]
		state.scan = &clusterScan{}
	}
	if body := fleetWarRoomPage(t, srv, "/warroom?scope=all").Body.String(); !strings.Contains(body, "3 reporting") || !strings.Contains(body, "No findings in this queue") {
		t.Error("healthy reporting clusters did not show a clean queue")
	}
	for _, cluster := range []string{"east", "west", "all"} {
		srv.states[cluster].scan = nil
	}
	if body := fleetWarRoomPage(t, srv, "/warroom?scope=all").Body.String(); !strings.Contains(body, "Current findings unavailable") || !strings.Contains(body, "<strong>—</strong>Total findings") {
		t.Error("all unavailable state missing")
	}
	state := srv.states["unavailable"]
	state.mu.Lock()
	state.initFailure = acquisition.FailureNone
	state.scan = &clusterScan{}
	state.observation.CompletedAt = time.Now()
	state.mu.Unlock()
	if body := fleetWarRoomPage(t, srv, "/warroom?scope=all").Body.String(); !strings.Contains(body, "1 reporting") {
		t.Error("recovered cluster not counted")
	}
}

func TestFleetWarRoomReturnValidation(t *testing.T) {
	srv := fleetWarRoomFixture()
	valid := "/warroom?scope=all&origin=west&severity=critical&tab=workloads&page=2&q=checkout"
	if got := srv.warRoomReturn(valid); got == "" {
		t.Fatal("valid return route rejected")
	}
	for _, raw := range []string{"https://evil.example/warroom?scope=all", "//evil.example/warroom?scope=all", "/warroom?scope=all&cluster=east", "/warroom?scope=all&origin=unknown", "/fleet?scope=all", "/warroom?scope=all&return=https://evil.example"} {
		if got := srv.warRoomReturn(raw); got != "" {
			t.Errorf("accepted invalid return %q as %q", raw, got)
		}
	}
	issue := warRoomIssue{Cluster: "west", Type: "crash_loop", Namespace: "payments", Resource: "checkout-0", ReturnURL: valid}
	href := withWarRoomReturn(warRoomIssueURL(issue, issue.Cluster), issue.ReturnURL)
	parsed, err := url.Parse(href)
	if err != nil || parsed.Query().Get("cluster") != "west" || parsed.Query().Get("return") != valid {
		t.Fatalf("investigation link = %q, err %v", href, err)
	}
}

func TestFleetWarRoomAISelectorsKeepCluster(t *testing.T) {
	body := fleetWarRoomPage(t, fleetWarRoomFixture(), "/warroom?scope=all").Body.String()
	pattern := regexp.MustCompile(`class="ai-chip" href="([^"]+)"`)
	selectors := map[string]string{}
	for _, match := range pattern.FindAllStringSubmatch(body, -1) {
		parsed, err := url.Parse(html.UnescapeString(match[1]))
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		if query.Get("tab") != "ai" || query.Get("issue") == "" || query.Get("return") != "/warroom?scope=all" {
			t.Fatalf("invalid AI link %s", parsed.String())
		}
		selectors[query.Get("cluster")] = query.Get("issue")
	}
	if selectors["east"] == "" || selectors["west"] == "" || selectors["east"] == selectors["west"] {
		t.Fatalf("AI selectors are not cluster-specific: %#v", selectors)
	}
}

func TestFleetWarRoomEscapesClusterNames(t *testing.T) {
	name := `east"<script>alert(1)</script>`
	srv := fleetWarRoomFixture()
	srv.clusterList = []string{name, "west"}
	srv.states[name] = srv.states["east"]
	body := fleetWarRoomPage(t, srv, "/warroom?scope=all").Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Error("cluster name was not safely escaped")
	}
	card := renderWarRoomCard(warRoomIssue{Type: `bad" onclick="alert(1)`, Namespace: "payments", Resource: "pod", Cluster: name, ReturnURL: "/warroom?scope=all"}, name)
	if strings.Contains(card, `wr-type-bad" onclick`) || !strings.Contains(card, "&#34;") {
		t.Error("issue type broke out of the card class attribute")
	}
}

func TestFleetWarRoomConcurrentPublication(t *testing.T) {
	srv := fleetWarRoomFixture()
	state := srv.states["east"]
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			state.mu.Lock()
			state.scan = &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: []analyzer.StalePod{{Name: fmt.Sprintf("pod-%d", i), Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical"}}}}
			state.observation.CompletedAt = time.Now()
			state.mu.Unlock()
		}
	}()
	for i := 0; i < 50; i++ {
		if got := fleetWarRoomPage(t, srv, "/warroom?scope=all"); got.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, got.Code)
		}
	}
	wg.Wait()
}

func TestOldestActiveTileKeepsScope(t *testing.T) {
	tile := regexp.MustCompile(`<a href="([^"]+)"><svg[^>]*><rect[^>]*/><path[^>]*/></svg><span><div class="summary-num">([^<]+)</div><div class="summary-label">Oldest Active`)
	href := func(t *testing.T, srv *server, path string) (*url.URL, string) {
		t.Helper()
		m := tile.FindStringSubmatch(fleetWarRoomPage(t, srv, path).Body.String())
		if m == nil {
			t.Fatalf("%s: no Oldest Active tile", path)
		}
		u, err := url.Parse(html.UnescapeString(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		return u, m[2]
	}
	// The fleet fixture has no incident store, so no finding is dated.
	for path, want := range map[string]string{
		"/warroom?scope=all": "/incidents?scope=all",
		"/warroom?scope=all&q=checkout&severity=critical&type=crash_loop&limit=50": "/incidents?q=checkout&scope=all&severity=critical&type=crash_loop",
		"/warroom?cluster=west":                   "/incidents?cluster=west",
		"/warroom?cluster=west&severity=critical": "/incidents?cluster=west&severity=critical",
	} {
		if got, value := href(t, fleetWarRoomFixture(), path); got.String() != want || value != "—" {
			t.Errorf("undated %s: tile shows %q and opens %q, want %q", path, value, got, want)
		}
	}
	dated := multiClusterFixture(t, 3)
	for _, path := range []string{"/warroom?scope=all", "/warroom?cluster=cluster-01"} {
		if got, value := href(t, dated, path); got.Path != "/investigate" || got.Query().Get("cluster") == "" || value != "0d" {
			t.Errorf("dated %s: tile shows %q and opens %q, want the oldest finding", path, value, got)
		}
	}
}
