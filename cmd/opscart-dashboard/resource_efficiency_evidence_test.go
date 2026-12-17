package main

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func evidenceAudit() *analyzer.WasteAudit {
	return &analyzer.WasteAudit{
		ScannedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		OrphanedPVCs: []analyzer.OrphanedPVC{
			{Name: "known", Namespace: "app", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 2 << 30, AgeDays: 9},
			{Name: "zero", Namespace: "app", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 0, AgeDays: 0},
			{Name: "unknown", Namespace: "app", Status: analyzer.PVCNeverBound, AgeDays: 4},
		},
		StaleJobs: []analyzer.StaleJob{{Name: "done", Namespace: "app", JobStatus: "Completed", CompletionTimeKnown: true, AgeDays: 7}},
	}
}

func csvByResource(t *testing.T, body []byte) (map[string]map[string]string, []string) {
	t.Helper()
	records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for _, r := range records[1:] {
		row := map[string]string{}
		for i, h := range records[0] {
			row[h] = r[i]
		}
		out[row["Resource"]] = row
	}
	return out, records[0]
}

func TestReviewExportsDistinguishKnownUnknownAndNotApplicable(t *testing.T) {
	m := buildReviewModel("one", "ctx", evidenceAudit(), availReporting, time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC))
	report, _ := buildReviewReport(m, nil)
	var out bytes.Buffer
	if err := writeReviewCSV(&out, report); err != nil {
		t.Fatal(err)
	}
	rows, _ := csvByResource(t, out.Bytes())
	want := map[string][4]string{ // age, age status, capacity, capacity status
		"known":   {"9", "Known", "2147483648", "Known"},
		"zero":    {"0", "Known", "0", "Known"},
		"unknown": {"4", "Known", "", "Unknown"},
		"done":    {"", "Unknown", "", "Not applicable"},
	}
	for name, w := range want {
		r := rows[name]
		got := [4]string{r["Resource age (days)"], r["Resource age status"], r["Requested capacity (bytes)"], r["Requested capacity status"]}
		if got != w {
			t.Errorf("%s: got %q want %q", name, got, w)
		}
	}
	if !strings.Contains(rows["known"]["Generated at"], "UTC") || !strings.Contains(rows["known"]["Scanned at"], "2026-01-02 03:04:05 UTC") {
		t.Errorf("report timestamps are not UTC: %q / %q", rows["known"]["Scanned at"], rows["known"]["Generated at"])
	}

	var x bytes.Buffer
	if err := writeReviewXLSX(&x, report); err != nil {
		t.Fatal(err)
	}
	inventory := xlsxPart(t, x.Bytes(), "xl/worksheets/sheet2.xml")
	for _, want := range []string{`<v>2147483648</v>`, `<v>0</v>`, ">Not applicable<", ">Unknown<"} {
		if !strings.Contains(inventory, want) {
			t.Errorf("XLSX inventory missing %s", want)
		}
	}
	summary := xlsxPart(t, x.Bytes(), "xl/worksheets/sheet1.xml")
	if !strings.Contains(summary, "Partial") || !strings.Contains(summary, `<v>2147483648</v>`) {
		t.Error("XLSX summary must state partial storage evidence and keep the known total numeric")
	}
	var h bytes.Buffer
	if err := writeReviewHTML(&h, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Not applicable", "Unknown", "Partial", "1 unknown request"} {
		if !strings.Contains(h.String(), want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
}

func xlsxPart(t *testing.T, data []byte, name string) string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Name == name {
			r, _ := f.Open()
			b, _ := io.ReadAll(r)
			r.Close()
			return string(b)
		}
	}
	t.Fatalf("missing %s", name)
	return ""
}

func TestReviewWorkbookHasDefaultStyle(t *testing.T) {
	m := buildReviewModel("one", "ctx", evidenceAudit(), availReporting, time.Now())
	report, _ := buildReviewReport(m, nil)
	var x bytes.Buffer
	if err := writeReviewXLSX(&x, report); err != nil {
		t.Fatal(err)
	}
	styles := xlsxPart(t, x.Bytes(), "xl/styles.xml")
	if !strings.Contains(styles, `<cellStyle name="Normal" xfId="0" builtinId="0"/>`) {
		t.Fatal("workbook has no default Normal cell style")
	}
}

func TestReviewExportOrderIsDeterministic(t *testing.T) {
	generated := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	forward := mixedReviewAudit()
	reversed := mixedReviewAudit()
	jobs := reversed.StaleJobs
	jobs[0], jobs[1] = jobs[1], jobs[0]
	render := func(a *analyzer.WasteAudit) string {
		report, _ := buildReviewReport(buildReviewModel("one", "ctx", a, availReporting, generated), nil)
		var out bytes.Buffer
		if err := writeReviewCSV(&out, report); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	want := render(forward)
	for i := 0; i < 50; i++ {
		if got := render(reversed); got != want {
			t.Fatalf("export order depends on detector order:\n%s\nvs\n%s", got, want)
		}
	}
	if strings.Count(want, ",cron,") != 2 {
		t.Fatal("legitimate multiple findings were not preserved")
	}
}
