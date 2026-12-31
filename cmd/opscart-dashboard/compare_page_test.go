package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

func compareTiles(body string) map[string]int {
	out := map[string]int{}
	for _, m := range compareTileRe.FindAllStringSubmatch(body, -1) {
		out[m[1]], _ = strconv.Atoi(m[2])
	}
	return out
}

func compareBody(t *testing.T, handler http.Handler, path string, status int) string {
	t.Helper()
	w := compareGet(t, handler, path)
	if w.Code != status {
		t.Fatalf("GET %s = %d, want %d: %s", path, w.Code, status, w.Body)
	}
	// Wrap opportunities are layout only.
	return strings.ReplaceAll(w.Body.String(), "<wbr>", "")
}

func mustContain(t *testing.T, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}

func TestCompareSelectorValidation(t *testing.T) {
	srv, _ := compareShop(t)
	mux := srv.newMux()
	for name, query := range map[string]string{
		"unknown cluster":   "ref_cluster=north&ref_ns=orders&tgt_cluster=west&tgt_ns=orders",
		"server address":    "ref_cluster=https%3A%2F%2F10.0.0.1&ref_ns=orders&tgt_cluster=west&tgt_ns=orders",
		"invalid namespace": "ref_cluster=east&ref_ns=..%2Fetc&tgt_cluster=west&tgt_ns=orders",
		"repeated value":    compareShopQuery + "&tgt_ns=empty",
		"page size":         compareShopQuery + "&size=100000",
		"page":              compareShopQuery + "&page=0",
		"status":            compareShopQuery + "&status=match",
		"kind":              compareShopQuery + "&kind=Pod",
		"health":            compareShopQuery + "&health=ready",
		"field":             compareShopQuery + "&field=nope",
		"sort":              compareShopQuery + "&sort=nope",
		"revision":          compareShopQuery + "&rev=%3Cscript%3E",
	} {
		t.Run(name, func(t *testing.T) {
			body := compareBody(t, mux, "/compare?"+query, http.StatusBadRequest)
			mustContain(t, body, "This comparison link is not valid")
			if strings.Contains(body, "cmp-row") {
				t.Error("an invalid request produced rows")
			}
		})
	}
	t.Run("unknown sidebar cluster", func(t *testing.T) {
		compareBody(t, mux, "/compare?cluster=north", http.StatusBadRequest)
	})
	t.Run("identical sides", func(t *testing.T) {
		body := compareBody(t, mux, "/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=east&tgt_ns=orders", http.StatusOK)
		mustContain(t, body, `data-message="identical" role="alert">`)
		if strings.Contains(body, "cmp-row") {
			t.Error("a namespace was compared with itself")
		}
	})
	t.Run("nothing selected", func(t *testing.T) {
		body := compareBody(t, mux, "/compare?cluster=west", http.StatusOK)
		mustContain(t, body, "No comparison selected", `<option value="west" selected>`, `<option value="empty">`)
	})
	t.Run("authentication", func(t *testing.T) {
		for _, path := range []string{comparePath, compareNamespacesPath + "?cluster=east", compareCSVPath, compareXLSXPath} {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s without credentials = %d", path, w.Code)
			}
		}
	})
	t.Run("namespace list", func(t *testing.T) {
		body := compareBody(t, mux, compareNamespacesPath+"?cluster=east", http.StatusOK)
		mustContain(t, body, `"namespaces":["empty","orders"]`, `"listing":"CURRENT"`)
		compareBody(t, mux, compareNamespacesPath, http.StatusBadRequest)
		compareBody(t, mux, compareNamespacesPath+"?cluster=north", http.StatusBadRequest)
	})
}

func TestComparePageResult(t *testing.T) {
	srv, clusters := compareShop(t)
	mux := srv.newMux()
	body := compareBody(t, mux, "/compare?"+compareShopQuery, http.StatusOK)

	want := map[string]int{"": 32, "unchanged": 25, "changed": 5, "reference-only": 1, "target-only": 1, "incomplete": 0}
	got := compareTiles(body)
	for status, n := range want {
		if got[status] != n {
			t.Errorf("summary %q = %d, want %d", status, got[status], n)
		}
	}
	mustContain(t, body, "Showing 1–20 of 32 workloads", "Image tag", "1.4.0", "1.5.0", "Protected",
		"Image registry &#43;1 more", "&lt;script&gt;alert(1)&lt;/script&gt;", "/compare/export.csv?")
	for _, secret := range []string{compareCanaryRef, compareCanaryTgt, compareHostile} {
		if strings.Contains(body, secret) {
			t.Errorf("page contains %q", secret)
		}
	}
	if n := strings.Count(body, `class="cmp-detail"`); n != 20 {
		t.Errorf("rendered %d detail rows, want those of the page only", n)
	}
	for name, cluster := range clusters {
		if actions := cluster.client.Actions(); len(actions) != 0 {
			t.Errorf("comparing made Kubernetes calls to %s: %v", name, actions)
		}
	}
}

func TestCompareFilters(t *testing.T) {
	srv, _ := compareShop(t)
	mux := srv.newMux()
	for name, c := range map[string]struct {
		query string
		rows  int
	}{
		"search ignores case":    {"q=CHECK", 1},
		"status":                 {"status=changed", 5},
		"differences only":       {"diff=1", 7},
		"field":                  {"field=image.tag", 2},
		"combined":               {"diff=1&field=image.tag&q=work", 1},
		"contradicting":          {"status=unchanged&diff=1", 0},
		"kind without workloads": {"kind=StatefulSet", 0},
		"health":                 {"health=unknown", 2},
		"last page":              {"page=2", 12},
		"page past the end":      {"page=9", 12},
		"page size":              {"size=50", 32},
	} {
		t.Run(name, func(t *testing.T) {
			body := compareBody(t, mux, "/compare?"+compareShopQuery+"&"+c.query, http.StatusOK)
			if n := strings.Count(body, `class="cmp-row"`); n != c.rows {
				t.Errorf("%d rows, want %d", n, c.rows)
			}
			if got := compareTiles(body); got[""] != 32 {
				t.Errorf("summary counts follow the filters: %v", got)
			}
		})
	}
}

func TestCompareEvidence(t *testing.T) {
	t.Run("cluster without inventory", func(t *testing.T) {
		srv, clusters := compareServer(t, "east", "west")
		clusters["east"].publish(compareResources([]string{"orders"}, compareDeployment("orders", "api", nil)))
		body := compareBody(t, srv.newMux(), "/compare?"+compareShopQuery, http.StatusOK)
		mustContain(t, body, "Target namespace unverified", "Not comparable")
		if got := compareTiles(body); got["reference-only"] != 0 || got["not-comparable"] != 1 {
			t.Errorf("summary = %v", got)
		}
	})
	t.Run("no runtime", func(t *testing.T) {
		srv, clusters := compareServer(t, "east", "west")
		clusters["east"].publish(compareResources([]string{"orders"}))
		srv.states["west"] = &dashboardState{ctx: "west"}
		body := compareBody(t, srv.newMux(), "/compare?"+compareShopQuery, http.StatusOK)
		mustContain(t, body, "Target cluster unavailable", "does not mean the namespaces are empty")
	})
	t.Run("access denied", func(t *testing.T) {
		srv, clusters := compareShop(t)
		state := clusters["west"].runtime.ClusterState()
		state.SetKindHealth(clusterstate.ResourceDeployments, clusterstate.AvailabilityUnavailable, clusterstate.FailurePermission)
		state.Publish()
		body := compareBody(t, srv.newMux(), "/compare?"+compareShopQuery, http.StatusOK)
		mustContain(t, body, "Target access denied", "Grant the dashboard")
		if got := compareTiles(body); got["reference-only"] != 0 || got["target-only"] != 0 {
			t.Errorf("absence claimed without evidence: %v", got)
		}
	})
	for name, c := range map[string]struct {
		kind clusterstate.Availability
		want string
	}{
		"stale":      {clusterstate.AvailabilityStale, "Target inventory stale"},
		"recovering": {clusterstate.AvailabilityRecovering, "Target inventory recovering"},
	} {
		t.Run(name, func(t *testing.T) {
			srv, clusters := compareShop(t)
			state := clusters["west"].runtime.ClusterState()
			state.SetKindHealth(clusterstate.ResourceDeployments, c.kind, clusterstate.FailureNone)
			state.Publish()
			body := compareBody(t, srv.newMux(), "/compare?"+compareShopQuery, http.StatusOK)
			mustContain(t, body, c.want, "partial")
			if got := compareTiles(body); got["reference-only"] != 0 || got["unchanged"] != 0 {
				t.Errorf("claimed on evidence that is not current: %v", got)
			}
		})
	}
	t.Run("empty and missing namespaces", func(t *testing.T) {
		srv, _ := compareShop(t)
		mux := srv.newMux()
		body := compareBody(t, mux, "/compare?ref_cluster=east&ref_ns=empty&tgt_cluster=west&tgt_ns=empty", http.StatusOK)
		mustContain(t, body, "Both namespaces are empty", "Reference namespace is empty")
		body = compareBody(t, mux, "/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=west&tgt_ns=nope", http.StatusOK)
		mustContain(t, body, "Target namespace not found", `<option value="nope" selected>nope (not listed)</option>`)
	})
}

// Two namespaces of one cluster must be read from one snapshot, also while
// the cluster publishes. Run with -race.
func TestCompareSameClusterWhilePublishing(t *testing.T) {
	srv, clusters := compareShop(t)
	mux := srv.newMux()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 50 {
			clusters["east"].publish(compareResources([]string{"orders", "empty"},
				compareDeployment("orders", "api-"+strconv.Itoa(i), nil)))
		}
	}()
	for range 20 {
		compareBody(t, mux, "/compare?ref_cluster=east&ref_ns=orders&tgt_cluster=east&tgt_ns=empty", http.StatusOK)
	}
	wg.Wait()
}

func TestCompareNavigation(t *testing.T) {
	srv, _ := compareShop(t)
	body := compareBody(t, srv.newMux(), "/settings?cluster=west", http.StatusOK)
	mustContain(t, body, `href="/compare?cluster=west"`)
	if strings.Index(body, "Incidents</a>") > strings.Index(body, "Compare</a>") ||
		strings.Index(body, "Compare</a>") > strings.Index(body, "Nodes</a>") {
		t.Error("Compare is not between Incidents and Nodes")
	}
}
