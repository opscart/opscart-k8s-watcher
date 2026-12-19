package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

func exportIncidents(t *testing.T, srv *server, target string) (*httptest.ResponseRecorder, [][]string) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.withStaleNotice(http.HandlerFunc(srv.handleIncidentsExport)).ServeHTTP(rec,
		httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != http.StatusOK {
		return rec, nil
	}
	rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("export is not valid CSV: %v", err)
	}
	return rec, rows
}

func TestIncidentExportIncludesEveryMatchingRecord(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	var batch []store.IncidentData
	for i := 0; i < 620; i++ {
		batch = append(batch, podIncident("shop", fmt.Sprintf("svc%03d-0", i), store.IssueCrashLoop, "high"))
	}
	batch = append(batch, podIncident("blog", "web-0", store.IssueOOMKilled, "critical"))
	upsertIncidents(t, db, "prod", batch...)

	rec, rows := exportIncidents(t, srv, "/incidents/export.csv?cluster=prod&ns=shop&page=3")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Join(rows[0], "|") != strings.Join(incidentExportHeader, "|") {
		t.Fatalf("header = %v", rows[0])
	}
	if len(rows) != 621 {
		t.Fatalf("exported %d records, want all 620 matching (beyond the visible page)", len(rows)-1)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content type %q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !regexp.MustCompile(
		`^attachment; filename="opscart-incidents-prod-\d{8}T\d{6}Z\.csv"$`).MatchString(cd) {
		t.Errorf("content disposition %q", cd)
	}
	first := rows[1]
	ts := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	for _, col := range []int{8, 9, 13} {
		if !ts.MatchString(first[col]) {
			t.Errorf("column %s = %q, want UTC RFC 3339", incidentExportHeader[col], first[col])
		}
	}
	want := []string{"prod", "shop", "Workload", "svc000-0", "svc000-0", "CrashLoopBackOff", "high", "Active"}
	if strings.Join(first[:8], "|") != strings.Join(want, "|") {
		t.Errorf("first row = %v, want prefix %v", first[:8], want)
	}
	if first[10] != "0" || first[11] != "0" || !strings.HasPrefix(first[12], "Connecting") {
		t.Errorf("reopen/restart/freshness = %q %q %q", first[10], first[11], first[12])
	}
}

func TestIncidentExportNeutralizesFormulasAndOmitsSensitiveValues(t *testing.T) {
	srv, db := newIncidentServer(t, "prod")
	hostile := store.IncidentData{
		Fingerprint: "+cmd/Workload/=HYPERLINK(\"http://x\")/crash_loop", Namespace: "+cmd",
		Resource: `=HYPERLINK("http://x"),"q"`, IssueType: "@SUM(1)", Severity: "-high",
		DetailsJSON: `{"message":"Bearer secret-token-xyz","logs":"password=hunter2"}`,
	}
	upsertIncidents(t, db, "prod", hostile)
	rec, rows := exportIncidents(t, srv, "/incidents/export.csv?cluster=prod")
	if rec.Code != http.StatusOK || len(rows) != 2 {
		t.Fatalf("status %d rows %d", rec.Code, len(rows))
	}
	for i, cell := range rows[1] {
		if cell != "" && strings.ContainsRune("=+-@\t\r|", rune(cell[0])) {
			t.Errorf("column %s starts with a formula character: %q", incidentExportHeader[i], cell)
		}
	}
	if rows[1][4] != `'=HYPERLINK("http://x"),"q"` {
		t.Errorf("focus pod = %q; quotes and commas must round-trip after neutralizing", rows[1][4])
	}
	for _, secret := range []string{"secret-token-xyz", "hunter2", "Bearer"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
}

func TestIncidentExportScopeFreshnessAndErrors(t *testing.T) {
	srv, db := newIncidentServer(t, "east", "west")
	upsertIncidents(t, db, "east", podIncident("shop", "api-0", store.IssueCrashLoop, "critical"))
	upsertIncidents(t, db, "west", podIncident("shop", "api-0", store.IssueCrashLoop, "critical"))
	setReporting(srv, "west", scanWith(time.Now(), nil), time.Now().Add(-2*staleAfter))

	rec, rows := exportIncidents(t, srv, "/incidents/export.csv?scope=all")
	if rec.Code != http.StatusOK || len(rows) != 3 {
		t.Fatalf("status %d rows %d", rec.Code, len(rows))
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "all-clusters") {
		t.Error("aggregated export filename does not name its scope")
	}
	if rows[2][0] != "west" || !strings.HasPrefix(rows[2][12], "Stale; last scan ") ||
		!strings.Contains(rows[2][12], "retained history") {
		t.Errorf("stale cluster freshness = %q", rows[2][12])
	}

	if rec, _ := exportIncidents(t, srv, "/incidents/export.csv?cluster=nope"); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown cluster = %d", rec.Code)
	}
	_, rows = exportIncidents(t, srv, "/incidents/export.csv?cluster=east&q=nothing-matches")
	if len(rows) != 1 {
		t.Errorf("empty result should be a header-only CSV, got %d rows", len(rows))
	}
	db.Close()
	if rec, _ := exportIncidents(t, srv, "/incidents/export.csv?cluster=east"); rec.Code != http.StatusInternalServerError {
		t.Errorf("database failure = %d, want 500 rather than an empty file", rec.Code)
	}
	disabled := newServer([]string{"prod"}, store.NullStore{}, 0, false)
	if rec, _ := exportIncidents(t, disabled, "/incidents/export.csv"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("disabled persistence = %d, want 503", rec.Code)
	}
}
