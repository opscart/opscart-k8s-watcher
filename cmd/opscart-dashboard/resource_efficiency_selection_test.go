package main

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

var (
	reviewRowTag      = regexp.MustCompile(`<tr [^>]*data-id="[^"]+"[^>]*>`)
	reviewEvidenceTag = regexp.MustCompile(`data-evidence="([^"]*)"`)
)

// reviewServer serves the complete authenticated mux with synthetic scans.
func reviewServer(t *testing.T, clusters ...string) (*server, http.Handler) {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	srv := newServer(clusters, &store.NullStore{}, 90, false)
	return srv, srv.newMux()
}

func setReviewScan(srv *server, cluster string, audit *analyzer.WasteAudit) {
	state := srv.getState(cluster)
	state.mu.Lock()
	state.scan = &clusterScan{wasteAudit: audit}
	state.observation.CompletedAt = time.Now()
	state.mu.Unlock()
}

func reviewRequest(h http.Handler, method, target string, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if method == http.MethodPost {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		if len(form) > 0 {
			target += "&" + form.Encode()
		}
		req = httptest.NewRequest(method, target, nil)
	}
	req.SetBasicAuth("review", "synthetic")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func rowAttr(tag, name string) string {
	m := regexp.MustCompile(` data-` + name + `="([^"]*)"`).FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	return m[1]
}

// selectionFromPage selects resources exactly as the browser would: it reads
// the selection identity the rendered page exposes for each namespace/name.
func selectionFromPage(t *testing.T, page string, resources ...[2]string) url.Values {
	t.Helper()
	form := url.Values{}
	if m := reviewEvidenceTag.FindStringSubmatch(page); m != nil {
		form.Set("evidence", m[1])
	}
	for _, want := range resources {
		found := false
		for _, tag := range reviewRowTag.FindAllString(page, -1) {
			if rowAttr(tag, "namespace") != want[0] || rowAttr(tag, "name") != want[1] {
				continue
			}
			token := rowAttr(tag, "token")
			if token == "" {
				token = rowAttr(tag, "id")
			}
			form.Add("selected", token)
			found = true
		}
		if !found {
			t.Fatalf("resource %s/%s not rendered", want[0], want[1])
		}
	}
	return form
}

func csvResourceNames(t *testing.T, body string) []string {
	t.Helper()
	records, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	col := -1
	for i, h := range records[0] {
		if h == "Resource" {
			col = i
		}
	}
	var names []string
	for _, r := range records[1:] {
		names = append(names, r[col])
	}
	return names
}

func pvcAudit(scanned time.Time, pvcs ...analyzer.OrphanedPVC) *analyzer.WasteAudit {
	return &analyzer.WasteAudit{ScannedAt: scanned, OrphanedPVCs: pvcs}
}

func boundPVC(namespace, name string, age int) analyzer.OrphanedPVC {
	return analyzer.OrphanedPVC{Name: name, Namespace: namespace, Status: analyzer.PVCBoundNoPod,
		RequestKnown: true, RequestedBytes: 1 << 30, AgeDays: age}
}

const reviewExport = "/api/resource-efficiency/export?cluster=one&format=csv"

func TestReviewSelectionSurvivesInsertionBeforeSelectedResource(t *testing.T) {
	srv, h := reviewServer(t, "one")
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	setReviewScan(srv, "one", pvcAudit(t0, boundPVC("app", "data", 30), boundPVC("app", "zeta", 5)))
	page := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String()
	form := selectionFromPage(t, page, [2]string{"app", "data"})

	// The next scan inserts "aaa", which sorts before "data".
	setReviewScan(srv, "one", pvcAudit(t0.Add(time.Hour), boundPVC("app", "aaa", 1), boundPVC("app", "data", 30), boundPVC("app", "zeta", 5)))
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := reviewRequest(h, method, reviewExport, form)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s export status %d: %s", method, rec.Code, rec.Body.String())
		}
		if names := csvResourceNames(t, rec.Body.String()); len(names) != 1 || names[0] != "data" {
			t.Fatalf("%s selected export substituted resources: %v", method, names)
		}
	}
}

func TestReviewSelectionSurvivesReordering(t *testing.T) {
	srv, h := reviewServer(t, "one")
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	setReviewScan(srv, "one", pvcAudit(t0, boundPVC("app", "data", 30), boundPVC("app", "logs", 9), boundPVC("web", "cache", 4)))
	page := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String()
	form := selectionFromPage(t, page, [2]string{"app", "logs"}, [2]string{"web", "cache"})
	setReviewScan(srv, "one", pvcAudit(t0.Add(time.Hour), boundPVC("web", "cache", 4), boundPVC("app", "logs", 9), boundPVC("app", "data", 30)))
	rec := reviewRequest(h, http.MethodGet, reviewExport, form)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if names := csvResourceNames(t, rec.Body.String()); strings.Join(names, ",") != "logs,cache" {
		t.Fatalf("reordered selection: %v", names)
	}
}

func TestReviewSelectionRejectsUnknownMissingAndChangedResources(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	ghost := reviewResourceID("one", "PersistentVolumeClaim", "app", "ghost") + ".00000000.30"
	pending := analyzer.OrphanedPVC{Name: "data", Namespace: "app", Status: analyzer.PVCNeverBound, AgeDays: 30}
	cases := []struct {
		name   string
		next   *analyzer.WasteAudit
		extra  string
		status int
	}{
		{"one valid and one unknown identifier", pvcAudit(t0, boundPVC("app", "data", 30)), ghost, http.StatusConflict},
		{"legacy positional identifier", pvcAudit(t0, boundPVC("app", "data", 30)), "resource-1", http.StatusBadRequest},
		{"selected resource removed", pvcAudit(t0.Add(time.Hour), boundPVC("app", "other", 30)), "", http.StatusConflict},
		{"recreated with the same name", pvcAudit(t0.Add(time.Hour), boundPVC("app", "data", 0)), "", http.StatusConflict},
		{"findings changed", pvcAudit(t0.Add(time.Hour), pending), "", http.StatusConflict},
		{"malformed identifier", pvcAudit(t0, boundPVC("app", "data", 30)), "not a token", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, h := reviewServer(t, "one")
			setReviewScan(srv, "one", pvcAudit(t0, boundPVC("app", "data", 30)))
			form := selectionFromPage(t, reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String(), [2]string{"app", "data"})
			if tc.extra != "" {
				form.Add("selected", tc.extra)
			}
			setReviewScan(srv, "one", tc.next)
			for _, format := range []string{"csv", "xlsx", "html"} {
				rec := reviewRequest(h, http.MethodGet, "/api/resource-efficiency/export?cluster=one&format="+format, form)
				if rec.Code != tc.status {
					t.Fatalf("%s: status %d, want %d: %s", format, rec.Code, tc.status, rec.Body.String())
				}
				body := rec.Body.String()
				if !strings.Contains(body, "Reload") || strings.Contains(rec.Header().Get("Content-Disposition"), "attachment") {
					t.Fatalf("%s: rejection is not actionable or still downloads: %s", format, body)
				}
			}
		})
	}
}

func TestReviewSelectionCannotCrossClusters(t *testing.T) {
	srv, h := reviewServer(t, "one", "two")
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	setReviewScan(srv, "one", pvcAudit(t0, boundPVC("app", "data", 30)))
	setReviewScan(srv, "two", pvcAudit(t0, boundPVC("app", "data", 30)))
	form := selectionFromPage(t, reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String(), [2]string{"app", "data"})
	rec := reviewRequest(h, http.MethodGet, "/api/resource-efficiency/export?cluster=two&format=csv", form)
	if rec.Code != http.StatusConflict {
		t.Fatalf("cluster one selection exported from cluster two: %d %s", rec.Code, rec.Body.String())
	}
}

func TestReviewSelectionLargeSelectionUsesPost(t *testing.T) {
	srv, h := reviewServer(t, "one")
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	audit := pvcAudit(t0)
	var want [][2]string
	for i := 0; i < 400; i++ {
		name := "claim-" + strings.Repeat("x", 40) + "-" + string(rune('a'+i%26)) + strings.Repeat("y", i/26)
		audit.OrphanedPVCs = append(audit.OrphanedPVCs, boundPVC("app", name, 10))
		want = append(want, [2]string{"app", name})
	}
	setReviewScan(srv, "one", audit)
	form := selectionFromPage(t, reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil).Body.String(), want...)
	rec := reviewRequest(h, http.MethodPost, "/api/resource-efficiency/export?cluster=one&format=csv", form)
	if rec.Code != http.StatusOK || len(csvResourceNames(t, rec.Body.String())) != 400 {
		t.Fatalf("POST selection of 400 resources failed: %d", rec.Code)
	}
}
