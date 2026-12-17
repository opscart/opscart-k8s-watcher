package main

import (
	"bytes"
	"encoding/csv"
	"html/template"
	"io"
	"strconv"
	"strings"
	"sync"
)

// reviewHeaders is the shared column contract for CSV, XLSX and HTML. The
// first reviewContextColumns repeat report context so each CSV row stands
// alone. Every numeric evidence column has a companion status column, so an
// empty value is always explained as Unknown or Not applicable — never zero.
var reviewHeaders = []string{
	"Cluster", "Evidence status", "Scanned at", "Generated at", "Export scope", "Applied filters", "Coverage",
	"Resource ID", "Resource kind", "Namespace", "Resource", "Category", "Finding", "Finding code",
	"Resource age (days)", "Resource age status", "Requested capacity (bytes)", "Requested capacity status",
	"Observed state", "Inference", "Limitations", "Read-only verification",
}

const reviewContextColumns = 7

type reviewCell struct {
	Text   string
	Number bool
}

func reviewNumber(n int64, known bool) reviewCell {
	if !known {
		return reviewCell{}
	}
	return reviewCell{Text: strconv.FormatInt(n, 10), Number: true}
}

func reviewRowCells(row reviewReportRow, report reviewReport) []reviewCell {
	r, f, m := row.Resource, row.Finding, report.Model
	text := func(values ...string) []reviewCell {
		cells := make([]reviewCell, len(values))
		for i, v := range values {
			cells[i] = reviewCell{Text: v}
		}
		return cells
	}
	cells := text(m.Cluster, m.Status, m.ScanTime, m.GeneratedAt, report.Scope, report.Filters, m.CoverageText(),
		r.ID, r.Kind, r.Namespace, r.Name, r.Category, f.Category, f.Subtype)
	cells = append(cells, reviewNumber(r.AgeDays, r.AgeKnown), reviewCell{Text: r.AgeStatus()},
		reviewNumber(r.CapacityBytes, r.CapacityStatus() == evidenceKnown), reviewCell{Text: r.CapacityStatus()})
	return append(cells, text(f.Observed, f.Inference, f.Limitations, f.Review)...)
}

// writeReviewCSV writes one row per finding; resource identity repeats for
// multiple findings.
func writeReviewCSV(w io.Writer, report reviewReport) error {
	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)
	if err := writer.Write(reviewHeaders); err != nil {
		return err
	}
	for _, row := range report.Rows {
		cells := reviewRowCells(row, report)
		values := make([]string, len(cells))
		for i, c := range cells {
			values[i] = c.Text
			if !c.Number {
				values[i] = safeSpreadsheetText(c.Text)
			}
		}
		if err := writer.Write(values); err != nil {
			return err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// safeSpreadsheetText neutralises formula injection in text cells.
func safeSpreadsheetText(s string) string {
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

var reviewHTMLTemplate = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("resource_efficiency_report.html").
		Funcs(template.FuncMap{"plural": reviewPlural}).
		ParseFS(templateFS, "templates/resource_efficiency_report.html"))
})

type reviewHTMLData struct {
	Report  reviewReport
	Stale   bool
	Headers []string
	Rows    [][]reviewCell
}

// writeReviewHTML renders a standalone, offline report with no external
// resources; html/template escapes all evidence text.
func writeReviewHTML(w io.Writer, report reviewReport) error {
	data := reviewHTMLData{Report: report, Stale: report.Model.Status == availStale, Headers: reviewHeaders[reviewContextColumns:]}
	for _, row := range report.Rows {
		data.Rows = append(data.Rows, reviewRowCells(row, report)[reviewContextColumns:])
	}
	var buf bytes.Buffer
	if err := reviewHTMLTemplate().Execute(&buf, data); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
