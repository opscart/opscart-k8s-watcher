package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// compareReport is one export: the reviewed result and the rows the filters
// keep, on every page.
type compareReport struct {
	Query       compareQuery
	Result      *compare.Result
	Revision    string
	GeneratedAt string
	// HealthReadAt is when runtime health was read, which is at export time
	// and can differ from what the page showed.
	HealthReadAt string
	Total        []compareRow // every row, for the summary counts
	Rows         []compareRow
}

// handleCompareExport recomputes the comparison and writes it only if what was
// reviewed still holds (compare_revision.go). Nothing the browser sends is
// exported.
func (srv *server) handleCompareExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "use GET", http.StatusMethodNotAllowed)
		return
	}
	q, err := srv.parseCompareQuery(r.URL.Query())
	if err != nil || !q.complete() || q.identical() || q.Rev == "" {
		http.Error(w, "export needs a comparison made on "+comparePath, http.StatusBadRequest)
		return
	}
	result, containers, err := srv.runComparison(q.compareSelection)
	if err != nil {
		log.Printf("compare export: %v", err)
		http.Error(w, "the comparison failed", http.StatusInternalServerError)
		return
	}
	read := time.Now().UTC()
	view := buildCompareView(result, containers)
	rows := filterCompareRows(view.Rows, q.Filter, q.Sort)
	w.Header().Set("Cache-Control", "no-store")
	if refusal, refused := reviewRefusal(q, view.Revision, compareHealthRevision(q.Filter, rows)); refused {
		refusal.Refresh = compareReloadHref(r.URL.Query())
		refuseCompareExport(w, r, refusal)
		return
	}

	now := time.Now().UTC()
	report := compareReport{
		Query: q, Result: result, Revision: view.Revision, GeneratedAt: now.Format(exportTimeFormat),
		HealthReadAt: read.Format(exportTimeFormat), Total: view.Rows, Rows: rows,
	}
	var buf bytes.Buffer
	extension, contentType := "csv", "text/csv; charset=utf-8"
	if r.URL.Path == compareXLSXPath {
		extension, contentType = "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
		err = writeWorkbook(&buf, compareSheets(report))
	} else {
		err = writeCompareCSV(&buf, report)
	}
	if err != nil {
		log.Printf("compare export: %v", err)
		http.Error(w, "the export could not be written", http.StatusInternalServerError)
		return
	}
	name := "opscart-compare-" + filenamePart(q.RefNamespace) + "-vs-" + filenamePart(q.TgtNamespace) +
		"-" + now.Format("20060102T150405Z") + "." + extension
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(buf.Bytes())
}

// refuseCompareExport answers the page's script with JSON it can show, and a
// direct visit with text the browser displays. Neither is a download.
func refuseCompareExport(w http.ResponseWriter, r *http.Request, refusal compareRefusal) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(refusal)
		return
	}
	http.Error(w, "Nothing was exported. "+refusal.Message+" Open "+refusal.Refresh+
		" to review the new result, then export it.", http.StatusConflict)
}

func filenamePart(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '_'
	}, s)
}

// compareCell neutralizes spreadsheet formulas, including ones behind leading
// control characters or spaces.
func compareCell(s string) string {
	if s != "" && unicode.IsControl([]rune(s)[0]) {
		return "'" + s
	}
	return safeSpreadsheetText(safeCell(s))
}

func compareCells(values ...string) []reviewCell {
	for i := range values {
		values[i] = compareCell(values[i])
	}
	return textCells(values...)
}

// numericFields hold plain integers, which stay numbers in a workbook. An
// image tag of digits is text.
var numericFields = map[compare.FieldID]bool{
	compare.FieldScalingReplicas: true, compare.FieldStrategyMinReadySeconds: true,
	compare.FieldStrategyProgressDeadline: true, compare.FieldStrategyRevisionHistory: true,
	compare.FieldProbeInitialDelay: true, compare.FieldProbePeriod: true, compare.FieldProbeTimeout: true,
	compare.FieldProbeSuccessThreshold: true, compare.FieldProbeFailureThreshold: true,
	compare.FieldProbeTerminationGrace: true,
}

func compareValueCell(id compare.FieldID, v compareValue) reviewCell {
	if _, err := strconv.ParseInt(v.Text, 10, 64); err == nil && numericFields[id] && v.State == "declared" {
		return reviewCell{Text: v.Text, Number: true}
	}
	return compareCells(v.Text)[0]
}

// compareRecord is one line of the flat representation: a differing field, a
// field that was not compared, or a workload with neither.
type compareRecord struct {
	Row   compareRow
	Type  string // "difference", "not-compared" or "workload"
	Field compareDifference
}

func compareRecords(rows []compareRow) []compareRecord {
	var out []compareRecord
	for _, row := range rows {
		for _, d := range row.Differences {
			out = append(out, compareRecord{row, "difference", d})
		}
		for _, g := range row.Gaps {
			out = append(out, compareRecord{row, "not-compared", g})
		}
		if len(row.Differences)+len(row.Gaps) == 0 {
			out = append(out, compareRecord{row, "workload", compareDifference{
				Label: row.Field, Reference: row.Reference, Target: row.Target}})
		}
	}
	return out
}

func compareEvidence(row compareRow) string {
	switch {
	case row.Status == statusNotComparable || row.Status == statusIncomplete:
		return "incomplete"
	case row.Partial:
		return "partial"
	}
	return "complete"
}

func compareRowNotes(row compareRow, d compareDifference) string {
	notes := append([]string(nil), row.Reasons...)
	if d.Gap != "" {
		notes = append(notes, d.Gap)
	}
	if d.Images != nil {
		notes = append(notes, "full images: "+d.Images.Reference+" → "+d.Images.Target)
	}
	return strings.Join(notes, "; ")
}

func compareFiltersText(f compareFilter) string {
	var out []string
	add := func(name, value string) {
		if value != "" {
			out = append(out, name+"="+value)
		}
	}
	add("search", f.Search)
	add("kind", f.Kind)
	add("status", f.Status)
	if f.Health != "" {
		add("health", compareHealthLabel(compare.HealthStatus(f.Health)))
	}
	add("field", f.Field)
	if f.DiffOnly {
		add("differences-only", "yes")
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// evidenceText is each kind's availability on both sides.
func evidenceText(result *compare.Result) string {
	var out []string
	for _, e := range result.Evidence {
		out = append(out, string(e.Resource)+": "+availabilityLabel(e.Reference.Availability)+
			" / "+availabilityLabel(e.Target.Availability))
	}
	return strings.Join(out, "; ")
}

var compareCSVHeader = []string{
	"Reference cluster", "Reference namespace", "Reference namespace state",
	"Target cluster", "Target namespace", "Target namespace state",
	"Generated at", "Policy version", "Comparison revision", "Applied filters",
	"Evidence availability (reference / target)",
	"Workload", "Kind", "Status", "Row evidence", "Runtime health", "Runtime health read at", "Record type",
	"Field ID", "Field", "Container or path", "Reference value", "Reference state", "Target value", "Target state",
	"Notes",
}

func writeCompareCSV(w io.Writer, report compareReport) error {
	q, result := report.Query, report.Result
	out := csv.NewWriter(w)
	if err := out.Write(compareCSVHeader); err != nil {
		return err
	}
	context := []string{
		q.RefCluster, q.RefNamespace, string(result.Reference.NamespaceState),
		q.TgtCluster, q.TgtNamespace, string(result.Target.NamespaceState),
		report.GeneratedAt, string(result.Policy), report.Revision, compareFiltersText(q.Filter), evidenceText(result),
	}
	for _, record := range compareRecords(report.Rows) {
		row, d := record.Row, record.Field
		values := append(append([]string(nil), context...),
			row.Name, string(row.Kind), row.Status.Label(), compareEvidence(row), compareHealthLabel(row.Health), report.HealthReadAt, record.Type,
			string(d.ID), d.Label, d.Where, d.Reference.Text, d.Reference.State, d.Target.Text, d.Target.State,
			compareRowNotes(row, d))
		for i := range values {
			values[i] = compareCell(values[i])
		}
		if err := out.Write(values); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}

func compareSheets(report compareReport) []excelSheet {
	q, result := report.Query, report.Result
	summary := excelSheet{Name: "Summary", Rows: [][]reviewCell{textCells("Workload comparison", "Value")}}
	text := func(label, value string) {
		summary.Rows = append(summary.Rows, compareCells(label, value))
	}
	number := func(label string, n int) {
		summary.Rows = append(summary.Rows, labelled(label, numberCell(n)))
	}
	text("Reference cluster", q.RefCluster)
	text("Reference namespace", q.RefNamespace)
	text("Reference namespace state", string(result.Reference.NamespaceState))
	text("Target cluster", q.TgtCluster)
	text("Target namespace", q.TgtNamespace)
	text("Target namespace state", string(result.Target.NamespaceState))
	text("Generated at (UTC)", report.GeneratedAt)
	text("Comparison policy version", string(result.Policy))
	text("Comparison revision", report.Revision)
	text("Runtime health read at (UTC)", report.HealthReadAt)
	text("Runtime health note", "Health is as of export time and can differ from the page reviewed")
	counts := map[compareStatus]int{}
	for _, row := range report.Total {
		counts[row.Status]++
	}
	number("Total workloads", len(report.Total))
	for _, status := range []compareStatus{statusUnchanged, statusChanged, statusReferenceOnly,
		statusTargetOnly, statusIncomplete, statusNotComparable} {
		number(status.Label(), counts[status])
	}
	number("Changed with partial evidence", result.Summary.DifferentPartial)
	text("Export scope", "All rows matching the filters, on every page")
	text("Applied filters", compareFiltersText(q.Filter))
	number("Exported workloads", len(report.Rows))
	for _, e := range result.Evidence {
		for _, side := range []struct {
			name string
			side compare.SideEvidence
		}{{"reference", e.Reference}, {"target", e.Target}} {
			value := availabilityLabel(side.side.Availability)
			if reason := failureText(side.side.Failure); reason != "" {
				value += " (" + reason + ")"
			}
			text("Evidence: "+string(e.Resource)+", "+side.name, value)
		}
	}

	workloads := excelSheet{Name: "Workloads", Filter: true, Rows: [][]reviewCell{textCells(
		"Workload", "Kind", "Status", "Row evidence", "Differing fields", "Fields not compared",
		"Runtime health", "Reference health", "Target health", "Reference scaling", "Target scaling", "Notes")}}
	differences := excelSheet{Name: "Differences", Filter: true, Rows: [][]reviewCell{textCells(
		"Workload", "Kind", "Container or path", "Field", "Field ID", "Reference value", "Target value",
		"Reference state", "Target state", "Record type", "Notes")}}
	for _, row := range report.Rows {
		cells := compareCells(row.Name, string(row.Kind), row.Status.Label(), compareEvidence(row))
		cells = append(cells, numberCell(len(row.Differences)), numberCell(len(row.Gaps)))
		cells = append(cells, compareCells(compareHealthLabel(row.Health), row.RefState, row.TgtState,
			row.RefScaling, row.TgtScaling, strings.Join(row.Reasons, "; "))...)
		workloads.Rows = append(workloads.Rows, cells)
	}
	for _, record := range compareRecords(report.Rows) {
		row, d := record.Row, record.Field
		if record.Type == "workload" && !row.Status.drift() {
			continue
		}
		cells := compareCells(row.Name, string(row.Kind), d.Where, d.Label, string(d.ID))
		cells = append(cells, compareValueCell(d.ID, d.Reference), compareValueCell(d.ID, d.Target))
		cells = append(cells, compareCells(d.Reference.State, d.Target.State, record.Type, compareRowNotes(row, d))...)
		differences.Rows = append(differences.Rows, cells)
	}
	return []excelSheet{summary, workloads, differences}
}
