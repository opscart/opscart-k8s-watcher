package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
)

// The dashboard no longer presents cost, but its public JSON responses keep
// their cost fields for existing integrations.
func TestPublicAPIKeepsCostFields(t *testing.T) {
	scan := &clusterScan{report: &models.CloudCostReport{ClusterName: "test-ctx", TotalMonthlyCost: 1234.5,
		NodePoolCosts: []models.NodePoolCost{{Name: "pool"}}}}
	_, h := hygieneServer(t, scan)
	for path, key := range map[string]string{
		"/api/overview?cluster=test-ctx": "total_monthly_cost",
		"/api/summary?cluster=test-ctx":  "monthly_cost",
	} {
		rec := hygieneGet(h, path)
		var body map[string]any
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
		if body[key] != 1234.5 {
			t.Errorf("%s %s = %v, want 1234.5", path, key, body[key])
		}
	}
	rec := hygieneGet(h, "/api/report?cluster=test-ctx")
	var report struct {
		TotalMonthlyCost float64 `json:"total_monthly_cost"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &report) != nil || report.TotalMonthlyCost != 1234.5 {
		t.Errorf("/api/report lost TotalMonthlyCost: %d %s", rec.Code, rec.Body.String()[:min(200, rec.Body.Len())])
	}
	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest("GET", "/api/summary", nil))
	if unauth.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated /api/summary = %d, want 401", unauth.Code)
	}
}

func TestFormatMoneyHandlesNegativeCreditsAndGrouping(t *testing.T) {
	for in, want := range map[float64]string{0: "0", 1234567.4: "1,234,567", -1234.4: "-1,234", 999: "999"} {
		if got := formatMoney(in); got != want {
			t.Errorf("formatMoney(%v) = %q, want %q", in, got, want)
		}
	}
}
