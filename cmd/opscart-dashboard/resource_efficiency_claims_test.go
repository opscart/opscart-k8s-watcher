package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

// Resource Efficiency is read-only evidence: it must never claim deletion is
// safe, invent money, or let operational failures leak into the review.
var forbiddenEfficiencyClaims = []string{
	"safe to delete", "automatically safe", "safely delete", "can be deleted", "delete now",
	"savings", "save $", "est. monthly", "monthly cost", "per month", "wasting money", "not calculated",
}

var dollarAmount = regexp.MustCompile(`\$\s?\d`)

func assertNoEfficiencyClaims(t *testing.T, surface, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, claim := range forbiddenEfficiencyClaims {
		if strings.Contains(lower, claim) {
			t.Errorf("%s contains unsupported claim %q", surface, claim)
		}
	}
	if dollarAmount.MatchString(text) {
		t.Errorf("%s contains a dollar amount", surface)
	}
}

func claimsAudit() *analyzer.WasteAudit {
	a := mixedReviewAudit()
	a.EstimatedMonthlyWaste, a.TotalWasteItems, a.OrphanedPVCStorageGB = 98765, 9, 500
	return a
}

func allReviewSurfaces(t *testing.T, a *analyzer.WasteAudit) map[string]string {
	t.Helper()
	report, _ := buildReviewReport(buildReviewModel("one", "ctx", a, availReporting, time.Now()), nil)
	var c, h, x bytes.Buffer
	if err := writeReviewCSV(&c, report); err != nil {
		t.Fatal(err)
	}
	if err := writeReviewHTML(&h, report); err != nil {
		t.Fatal(err)
	}
	if err := writeReviewXLSX(&x, report); err != nil {
		t.Fatal(err)
	}
	var sheets strings.Builder
	for _, part := range []string{"sheet1", "sheet2", "sheet3", "sheet4", "sheet5", "sheet6"} {
		sheets.WriteString(xlsxPart(t, x.Bytes(), "xl/worksheets/"+part+".xml"))
	}
	return map[string]string{"page": renderWasteForTest(t, a), "csv": c.String(), "html": h.String(), "xlsx": sheets.String()}
}

func TestResourceEfficiencyMakesNoDeletionOrCostClaims(t *testing.T) {
	for surface, text := range allReviewSurfaces(t, claimsAudit()) {
		assertNoEfficiencyClaims(t, surface, text)
		if strings.Contains(text, "98765") || strings.Contains(text, "500 GB") {
			t.Errorf("%s exposes legacy unsupported estimates", surface)
		}
	}
	raw, err := templateFS.ReadFile("templates/waste.html")
	if err != nil {
		t.Fatal(err)
	}
	assertNoEfficiencyClaims(t, "template", string(raw))
}

func TestResourceEfficiencyExcludesOperationalFindingsEverywhere(t *testing.T) {
	for surface, text := range allReviewSurfaces(t, claimsAudit()) {
		for _, leaked := range []string{">crash<", ",crash,", "Pod failure evidence", "Ingress backend evidence", ">api<", ",api,"} {
			if strings.Contains(text, leaked) {
				t.Errorf("%s leaks operational finding %q", surface, leaked)
			}
		}
	}
}

func TestResourceEfficiencyMissingEvidenceIsNotZero(t *testing.T) {
	page := renderWasteForTest(t, nil)
	if !strings.Contains(page, "Resource audit unavailable") || strings.Contains(page, ">0<") || strings.Contains(page, "0 B") {
		t.Fatal("unavailable audit rendered as zero")
	}
	partial := &analyzer.WasteAudit{DetectorWarnings: []analyzer.WasteDetectorWarning{{Category: "Orphaned PVCs", Error: "forbidden"}}}
	surfaces := allReviewSurfaces(t, partial)
	if strings.Contains(surfaces["page"], "0 B") || !strings.Contains(surfaces["page"], "Unknown") {
		t.Error("incomplete PVC coverage rendered zero storage on the page")
	}
	for _, surface := range []string{"html", "xlsx"} {
		if strings.Contains(surfaces[surface], "0 B") || !strings.Contains(surfaces[surface], "Unknown") {
			t.Errorf("%s presents incomplete storage evidence as zero", surface)
		}
	}
}
