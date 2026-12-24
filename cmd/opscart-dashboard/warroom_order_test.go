package main

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var (
	roomRowRE = regexp.MustCompile(`(?s)<a href="#finding-(\d+)" class="room-row (\w+)[^>]*>.*?<b>([^<]*)</b>(?:<small>([^<]*)</small>)?</span>(?:<span class="room-cluster" title="([^"]*)">)?.*?</a>`)
	restartRE = regexp.MustCompile(`</span>([\d,]+|—)</span></a>`)
)

type roomRow struct{ Rank, Severity, Name, Namespace, Cluster, Restarts string }

func (r roomRow) identity() string { return r.Cluster + "/" + r.Namespace + "/" + r.Name }

func roomRows(t *testing.T, srv *server, path string) ([]roomRow, string) {
	t.Helper()
	rec := fleetWarRoomPage(t, srv, path)
	if rec.Code == http.StatusSeeOther { // the default size is left out of URLs
		rec = fleetWarRoomPage(t, srv, rec.Header().Get("Location"))
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d", path, rec.Code)
	}
	var rows []roomRow
	for _, m := range roomRowRE.FindAllStringSubmatch(rec.Body.String(), -1) {
		row := roomRow{Rank: m[1], Severity: m[2], Name: m[3], Namespace: m[4], Cluster: m[5]}
		if r := restartRE.FindStringSubmatch(m[0]); r != nil {
			row.Restarts = r[1]
		}
		rows = append(rows, row)
	}
	return rows, rec.Body.String()
}

// allRoomRows walks every page and checks ranks stay contiguous.
func allRoomRows(t *testing.T, srv *server, path string, total, size int) []roomRow {
	t.Helper()
	var all []roomRow
	for page := 1; page <= (total+size-1)/size; page++ {
		rows, body := roomRows(t, srv, fmt.Sprintf("%s&limit=%d&page=%d", path, size, page))
		from := (page-1)*size + 1
		if want := fmt.Sprintf("Showing %d–%d of %d ", from, min(page*size, total), total); !strings.Contains(body, want) {
			t.Fatalf("%s page %d: missing range %q", path, page, want)
		}
		all = append(all, rows...)
	}
	seen := map[string]bool{}
	for i, row := range all {
		if row.Rank != fmt.Sprint(i+1) {
			t.Fatalf("row %d has rank %s", i+1, row.Rank)
		}
		if seen[row.identity()] {
			t.Fatalf("finding repeated: %s", row.identity())
		}
		seen[row.identity()] = true
	}
	if len(all) != total {
		t.Fatalf("%s by %d: %d findings, want %d", path, size, len(all), total)
	}
	return all
}

func clusterRows(rows []roomRow, cluster string) []string {
	var out []string
	for _, row := range rows {
		if row.Cluster == cluster {
			out = append(out, row.Namespace+"/"+row.Name)
		}
	}
	return out
}

func TestQueuePagesHoldEveryFindingOnce(t *testing.T) {
	for _, clusters := range []int{1, 3, 11, 50} {
		t.Run(fmt.Sprintf("%d clusters", clusters), func(t *testing.T) {
			srv := multiClusterFixture(t, clusters)
			scopes := []string{"/warroom?scope=all", "/warroom?scope=all&order=priority"}
			if clusters == 1 {
				scopes = []string{"/warroom?cluster=cluster-01"}
			}
			for _, scope := range scopes {
				var first []roomRow
				for _, size := range pageSizes {
					rows := allRoomRows(t, srv, scope+"&tab=workloads", fixtureWorkloads, size)
					if first == nil {
						first = rows
					} else if !reflect.DeepEqual(rows, first) {
						t.Fatalf("%s: order depends on page size %d", scope, size)
					}
				}
				allRoomRows(t, srv, scope+"&tab=namespaces", fixtureNamespaces, 50)
				_, body := roomRows(t, srv, scope)
				if !strings.Contains(body, "<strong>714</strong>Total findings") {
					t.Errorf("%s: total finding count changed", scope)
				}
				if strings.Contains(body, "stale-only") {
					t.Errorf("%s: stale findings entered the queue", scope)
				}
			}
		})
	}
}

func TestQueueAcrossClustersOrdering(t *testing.T) {
	srv := multiClusterFixture(t, 11)
	across := allRoomRows(t, srv, "/warroom?scope=all", fixtureWorkloads, 100)
	priority := allRoomRows(t, srv, "/warroom?scope=all&order=priority", fixtureWorkloads, 100)

	severity := func(rows []roomRow) string {
		var b strings.Builder
		for _, row := range rows {
			b.WriteByte(row.Severity[0])
		}
		return b.String()
	}
	if severity(across) != severity(priority) || strings.Contains(severity(across), "hc") {
		t.Error("severity precedence is not global")
	}
	// The dominating cluster fills the first priority page; across clusters,
	// all eight clusters with findings appear before any appears twice.
	firstEight := map[string]bool{}
	for i := 0; i < 8; i++ {
		firstEight[across[i].Cluster] = true
		if priority[i].Cluster != "cluster-01" {
			t.Errorf("priority row %d from %s, want the dominating cluster", i+1, priority[i].Cluster)
		}
	}
	if len(firstEight) != 8 {
		t.Errorf("first rotation covers %d clusters, want 8", len(firstEight))
	}
	for _, cluster := range srv.clusterList {
		if !reflect.DeepEqual(clusterRows(across, cluster), clusterRows(priority, cluster)) {
			t.Errorf("%s: ranking within the cluster changed", cluster)
		}
	}
	if again := allRoomRows(t, srv, "/warroom?scope=all", fixtureWorkloads, 100); !reflect.DeepEqual(across, again) {
		t.Error("ordering is not deterministic")
	}
}

func TestQueueOrderExplanationAndFilters(t *testing.T) {
	srv := multiClusterFixture(t, 11)
	_, body := roomRows(t, srv, "/warroom?scope=all")
	if !strings.Contains(body, "clusters take turns") || !strings.Contains(body, "This is number 1 of the matching critical findings from cluster-01") {
		t.Error("details do not explain the across-clusters rank")
	}
	_, body = roomRows(t, srv, "/warroom?scope=all&order=priority")
	if strings.Contains(body, "This is number") || !strings.Contains(body, "then restart count within the same severity") {
		t.Error("details do not explain the priority rank")
	}
	_, body = roomRows(t, srv, "/warroom?cluster=cluster-01")
	if strings.Contains(body, "Across clusters") || !strings.Contains(body, "Ties keep scan order.") {
		t.Error("single-cluster ranking or its explanation changed")
	}

	// Every page link keeps the filters, order and size; changing size or
	// order goes back to the first page.
	path := "/warroom?scope=all&severity=high&q=checkout&order=priority&limit=10&tab=workloads&page=3"
	_, body = roomRows(t, srv, path)
	for _, link := range regexp.MustCompile(`<a href="([^"]+)"[^>]*aria-label="(?:Page|Next|Previous|First|Last|\d+ rows)[^"]*"`).FindAllStringSubmatch(body, -1) {
		u, err := url.Parse(html.UnescapeString(link[1]))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("scope") != "all" || q.Get("severity") != "high" || q.Get("q") != "checkout" || q.Get("order") != "priority" || q.Get("tab") != "workloads" {
			t.Errorf("page link lost state: %s", u)
		}
		if strings.Contains(link[0], "rows per page") == q.Has("page") && !strings.Contains(link[0], "First page") && !strings.Contains(link[0], `"Page 1"`) {
			t.Errorf("unexpected page in %s", link[0])
		}
	}
	if !strings.Contains(body, "(filtered)") {
		t.Error("filtered total is not labelled")
	}
	filters := regexp.MustCompile(`(?s)<form class="toolbar.*?</form>`).FindString(body)
	if strings.Contains(filters, `name="page"`) || !strings.Contains(filters, `name="limit" value="10"`) || !strings.Contains(filters, `name="order" value="priority"`) {
		t.Error("filter form must reset the page and keep size and order")
	}
}

func TestQueueParametersAreBounded(t *testing.T) {
	srv := multiClusterFixture(t, 3)
	for path, want := range map[string]string{
		"/warroom?scope=all&limit=100000":             "/warroom?scope=all",
		"/warroom?scope=all&limit=25":                 "/warroom?scope=all",
		"/warroom?scope=all&page=-3":                  "/warroom?scope=all",
		"/warroom?scope=all&page=9999999999999999999": "/warroom?scope=all",
		"/warroom?scope=all&order=restarts":           "/warroom?scope=all",
		"/warroom?cluster=cluster-01&limit=10":        "/warroom?cluster=cluster-01",
		"/warroom?cluster=cluster-01&order=priority":  "/warroom?cluster=cluster-01",
	} {
		if rec := fleetWarRoomPage(t, srv, path); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != want {
			t.Errorf("%s: status %d to %q, want %q", path, rec.Code, rec.Header().Get("Location"), want)
		}
	}
	rows, body := roomRows(t, srv, "/warroom?scope=all&page=900")
	if len(rows) != 12 || !strings.Contains(body, "Showing 351–362 of 362") {
		t.Errorf("page past the end shows %d rows, want the last page", len(rows))
	}
}

func TestSingleClusterInvestigationReturn(t *testing.T) {
	srv := multiClusterFixture(t, 3)
	path := "/warroom?cluster=cluster-01&limit=25&page=2&severity=high&tab=workloads"
	_, body := roomRows(t, srv, path)
	m := regexp.MustCompile(`class="investigate-btn" href="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no investigation link")
	}
	investigate, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	got, err := url.Parse(srv.warRoomReturn(investigate.Query().Get("return")))
	want, _ := url.Parse(path)
	if err != nil || !reflect.DeepEqual(got.Query(), want.Query()) {
		t.Fatalf("return = %q, want %q", got, path)
	}
	rec := httptest.NewRecorder()
	srv.handleInvestigationPage(rec, httptest.NewRequest("GET", investigate.String(), nil))
	if !strings.Contains(html.UnescapeString(rec.Body.String()), `href="`+got.String()+`"`) {
		t.Error("investigation page does not link back to the queue page")
	}
	if _, body = roomRows(t, srv, "/warroom?cluster=cluster-01"); strings.Contains(body, "return=") {
		t.Error("default view needs no return route")
	}
	for _, raw := range []string{"/warroom?cluster=unknown", "/warroom?cluster=cluster-01&next=x", "/warroom?cluster=cluster-01&cluster=cluster-03", "/warroom", "//evil.example/warroom?cluster=cluster-01"} {
		if got := srv.warRoomReturn(raw); got != "" {
			t.Errorf("accepted return %q as %q", raw, got)
		}
	}
}
