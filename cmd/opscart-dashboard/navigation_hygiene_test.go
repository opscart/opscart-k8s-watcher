package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// hygieneServer returns a server with one reporting cluster and the real mux,
// so redirects and sidebar links are exercised exactly as served.
func hygieneServer(t *testing.T, scan *clusterScan) (*server, http.Handler) {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "u")
	t.Setenv("OPSCART_AUTH_PASS", "p")
	srv := newServer([]string{"test-ctx"}, &store.NullStore{}, 90, false)
	state := srv.getState("test-ctx")
	state.mu.Lock()
	state.scan = scan
	state.mu.Unlock()
	return srv, srv.newMux()
}

func hygieneGet(h http.Handler, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.SetBasicAuth("u", "p")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func pricedScan(withPricing bool) *clusterScan {
	scan := &clusterScan{
		report:     &models.CloudCostReport{ClusterName: "test-ctx"},
		wasteAudit: &analyzer.WasteAudit{OrphanedPVCs: []analyzer.OrphanedPVC{{Name: "claim", Namespace: "app", Status: analyzer.PVCBoundNoPod}}},
	}
	if withPricing {
		scan.report.TotalMonthlyCost = 12345.67
		scan.nodeOptimizationSavings = []analyzer.NodeOptimizationSavingsProjection{
			{Available: true, EstimatedMonthlySavings: f64ptr(182), Currency: "USD"},
		}
	}
	return scan
}

var moneyPattern = regexp.MustCompile(`\$\s?\d|\d\s?(USD|EUR|GBP)\b|/\s?mo(nth)?\b`)

// Dashboard pages must not present monetary or FinOps content, whether or not
// the scan carries pricing data computed for the CLI and API.
func TestDashboardPagesHaveNoMonetaryPresentation(t *testing.T) {
	pages := []string{"/", "/warroom", "/incidents", "/infrastructure", "/infrastructure?tab=pools",
		"/infrastructure?tab=capacity", "/namespaces", "/security", "/waste", "/settings", "/settings/diagnostics"}
	banned := []string{"finops", "cost intelligence", "estimated savings", "monthly cost", "cost optimization", "pricing", "currency", "resource efficiency"}
	for _, withPricing := range []bool{false, true} {
		_, h := hygieneServer(t, pricedScan(withPricing))
		for _, page := range pages {
			rec := hygieneGet(h, page+map[bool]string{true: "&cluster=test-ctx", false: "?cluster=test-ctx"}[strings.Contains(page, "?")])
			if rec.Code != http.StatusOK {
				t.Errorf("pricing=%v %s status = %d", withPricing, page, rec.Code)
				continue
			}
			body := rec.Body.String()
			if m := moneyPattern.FindString(body); m != "" {
				t.Errorf("pricing=%v %s presents monetary value %q", withPricing, page, m)
			}
			lower := strings.ToLower(body)
			for _, word := range banned {
				if strings.Contains(lower, word) {
					t.Errorf("pricing=%v %s contains %q", withPricing, page, word)
				}
			}
		}
	}
}

func TestSidebarGroupsResourceHygieneAndSecurityUnderGovernance(t *testing.T) {
	_, h := hygieneServer(t, pricedScan(false))
	body := hygieneGet(h, "/waste?cluster=test-ctx").Body.String()
	order := []string{">Operations</div>", ">Governance</div>", "</span> Resource Hygiene</a>", "</span> Security</a>", ">System</div>"}
	last := -1
	for _, label := range order {
		pos := strings.Index(body, label)
		if pos < 0 || pos < last {
			t.Fatalf("sidebar label %q missing or out of order", label)
		}
		last = pos
	}
	for _, gone := range []string{">Efficiency<", ">Risk<", "Resource Efficiency", "Node Optimization", "Optimizations"} {
		if strings.Contains(body, gone) {
			t.Errorf("sidebar still contains %q", gone)
		}
	}
	if !strings.Contains(body, "<h1>Resource Hygiene</h1>") || !strings.Contains(body, "<title>Resource Hygiene") {
		t.Error("Resource Hygiene heading or title missing")
	}
}

// Every internal link rendered in the sidebar must resolve.
func TestSidebarLinksResolve(t *testing.T) {
	_, h := hygieneServer(t, pricedScan(false))
	body := hygieneGet(h, "/waste?cluster=test-ctx").Body.String()
	start, end := strings.Index(body, `<aside class="sidebar">`), strings.Index(body, `</aside>`)
	if start < 0 || end < start {
		t.Fatal("sidebar not rendered")
	}
	links := regexp.MustCompile(`href="(/[^"]*)"`).FindAllStringSubmatch(body[start:end], -1)
	if len(links) < 8 {
		t.Fatalf("expected sidebar links, found %d", len(links))
	}
	for _, link := range links {
		target := strings.ReplaceAll(link[1], "&amp;", "&")
		if strings.HasPrefix(target, "/static/") {
			continue
		}
		if code := hygieneGet(h, target).Code; code >= 400 {
			t.Errorf("sidebar link %s returned %d", target, code)
		}
	}
}

func TestLegacyBookmarksStillResolve(t *testing.T) {
	_, h := hygieneServer(t, pricedScan(false))
	cases := []struct{ from, wantPrefix string }{
		{"/optimizations?cluster=test-ctx", "/waste?cluster=test-ctx"},
		{"/optimizations", "/waste"},
		{"/node-optimization?cluster=test-ctx", "/infrastructure?"},
	}
	for _, tc := range cases {
		rec := hygieneGet(h, tc.from)
		if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), tc.wantPrefix) {
			t.Errorf("%s -> %d %q, want redirect to %s", tc.from, rec.Code, rec.Header().Get("Location"), tc.wantPrefix)
		}
	}
	if loc := hygieneGet(h, "/node-optimization?cluster=test-ctx").Header().Get("Location"); !strings.Contains(loc, "tab=capacity") || !strings.Contains(loc, "cluster=test-ctx") {
		t.Errorf("node-optimization redirect lost tab or cluster: %q", loc)
	}
	if code := hygieneGet(h, "/waste?cluster=test-ctx").Code; code != http.StatusOK {
		t.Errorf("/waste bookmark status = %d", code)
	}
	if code := hygieneGet(h, "/costs").Code; code != http.StatusNotFound {
		t.Errorf("/costs status = %d, want 404", code)
	}
}

func TestCapacitySimulationIsThirdNodesTab(t *testing.T) {
	srv := fxServer(map[string]*clusterScan{"alpha": fxAlpha()}, "alpha")
	code, body := fxGet(t, srv, "/infrastructure?cluster=alpha")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	start := strings.Index(body, `aria-label="Node views"`)
	if start < 0 {
		t.Fatal("Node views tab group missing")
	}
	group := body[start : start+strings.Index(body[start:], "</div>")]
	nodes, pools, capacity := strings.Index(group, ">Nodes"), strings.Index(group, ">Node pools"), strings.Index(group, ">Capacity simulation<")
	if nodes < 0 || pools < nodes || capacity < pools {
		t.Fatalf("tab order wrong: %q", group)
	}
	if strings.Contains(body, "Node Optimization") {
		t.Error("standalone Node Optimization entry reappeared")
	}
}

var emptySection = regexp.MustCompile(`<section[^>]*>\s*</section>|<(div|li)[^>]*class="[^"]*\b(card|kpi|panel|ov-card)\b[^"]*"[^>]*>\s*</(div|li)>`)

// Removing cost content must not leave empty layout sections behind.
func TestPagesHaveNoEmptyLayoutSections(t *testing.T) {
	for _, withPricing := range []bool{false, true} {
		_, h := hygieneServer(t, pricedScan(withPricing))
		for _, page := range []string{"/", "/warroom", "/namespaces", "/security", "/waste", "/settings"} {
			body := hygieneGet(h, page+"?cluster=test-ctx").Body.String()
			if m := emptySection.FindString(body); m != "" {
				t.Errorf("pricing=%v %s has an empty layout element: %q", withPricing, page, m)
			}
		}
	}
}
