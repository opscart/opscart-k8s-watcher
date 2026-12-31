package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type excelSheet struct {
	Name   string
	Rows   [][]reviewCell
	Filter bool
}

func textCells(values ...string) []reviewCell {
	out := make([]reviewCell, len(values))
	for i, v := range values {
		out[i] = reviewCell{Text: v}
	}
	return out
}

func labelled(label string, value reviewCell) []reviewCell {
	return []reviewCell{{Text: label}, value}
}

func numberCell(n int) reviewCell { return reviewCell{Text: strconv.Itoa(n), Number: true} }

func summarySheet(report reviewReport) excelSheet {
	m, s := report.Model, report.Storage
	storage := reviewCell{Text: evidenceUnknown}
	if s.Status() != evidenceUnknown {
		storage = reviewCell{Text: strconv.FormatInt(s.KnownBytes, 10), Number: true}
	}
	return excelSheet{Name: "Executive Summary", Filter: true, Rows: [][]reviewCell{
		textCells("Resource Hygiene executive summary", "Value"),
		textCells("Cluster", m.Cluster), textCells("Evidence status", m.Status),
		textCells("Scan time (UTC)", m.ScanTime), textCells("Report generated (UTC)", m.GeneratedAt),
		textCells("Scope", report.Scope), textCells("Applied filters", report.Filters), textCells("Coverage", m.CoverageText()),
		labelled("Resources for review", numberCell(len(report.Resources))), labelled("Findings", numberCell(len(report.Rows))),
		labelled("Known requested storage (bytes)", storage),
		textCells("Requested storage evidence", s.Status()+" — "+s.Detail()),
		labelled("Unknown PVC requests", numberCell(s.Unknown)),
	}}
}

func methodologySheet(m reviewModel) excelSheet {
	sheet := excelSheet{Name: "Methodology and Limitations", Filter: true, Rows: [][]reviewCell{
		textCells("Topic", "Method or limitation"),
		textCells("Granularity", "One row per finding. Resource identity repeats for multiple findings."),
		textCells("Resource ID", "Stable opaque identity derived from cluster, kind, namespace and name; it does not change between scans."),
		textCells("Evidence status columns", "Known values are numeric. Unknown and Not applicable values are empty "+
			"and named in the companion status column; they never mean zero."),
		textCells("Cluster scope", m.Cluster), textCells("Scan time (UTC)", m.ScanTime),
		textCells("Evidence status", m.Status), textCells("Coverage", m.CoverageText()),
		textCells("PVC requests", "Requested capacity is neither measured idle storage nor confirmed reclaimable capacity. Missing requests are unknown."),
		textCells("Zero replicas", "A zero configured replica count can be intentional; time at zero is unknown."),
		textCells("Retention", "ReplicaSets and Jobs may be retained for rollback, audit, or operational needs."),
		textCells("Resource age", "Age is time since creation, not time in the observed state."),
		textCells("Completeness", "Incomplete acquisition cannot establish resource absence."),
		textCells("Operational findings", "Operational failure findings are excluded from this report and remain in War Room and Incidents."),
	}}
	for _, warning := range m.Warnings {
		sheet.Rows = append(sheet.Rows, textCells("Coverage warning: "+warning.Category, "check incomplete"))
	}
	if m.Status == availStale {
		sheet.Rows = append(sheet.Rows, textCells("HISTORICAL EVIDENCE",
			"This stale cluster report reflects last known evidence, not current resource state."))
	}
	return sheet
}

func reviewSheets(report reviewReport) []excelSheet {
	header := textCells(reviewHeaders...)
	inventory := excelSheet{Name: "Resource Inventory", Rows: [][]reviewCell{header}, Filter: true}
	byCategory := map[string]*excelSheet{
		"Storage":   {Name: "Storage Review", Rows: [][]reviewCell{header}, Filter: true},
		"Workloads": {Name: "Workload Review", Rows: [][]reviewCell{header}, Filter: true},
		"Retention": {Name: "Retention Review", Rows: [][]reviewCell{header}, Filter: true},
	}
	for _, row := range report.Rows {
		cells := reviewRowCells(row, report)
		inventory.Rows = append(inventory.Rows, cells)
		if sheet := byCategory[row.Resource.Category]; sheet != nil {
			sheet.Rows = append(sheet.Rows, cells)
		}
	}
	return []excelSheet{summarySheet(report), inventory, *byCategory["Storage"], *byCategory["Workloads"],
		*byCategory["Retention"], methodologySheet(report.Model)}
}

const (
	xlsxNS       = `http://schemas.openxmlformats.org/spreadsheetml/2006/main`
	xlsxRelNS    = `http://schemas.openxmlformats.org/officeDocument/2006/relationships`
	xlsxPkgRelNS = `http://schemas.openxmlformats.org/package/2006/relationships`
	xlsxCTPrefix = `application/vnd.openxmlformats-officedocument.spreadsheetml.`
	// xlsxStyles declares the default "Normal" cell style that spreadsheet
	// applications expect, plus a header style (index 1).
	xlsxStyles = `<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="` + xlsxNS + `">` +
		`<fonts count="2"><font><sz val="11"/><name val="Aptos"/></font>` +
		`<font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Aptos"/></font></fonts>` +
		`<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>` +
		`<fill><patternFill patternType="solid"><fgColor rgb="FF172554"/><bgColor indexed="64"/></patternFill></fill></fills>` +
		`<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>` +
		`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
		`<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
		`<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs>` +
		`<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>` +
		`<dxfs count="0"/><tableStyles count="0" defaultTableStyle="TableStyleMedium2" defaultPivotStyle="PivotStyleLight16"/>` +
		`</styleSheet>`
)

func workbookParts(sheets []excelSheet) map[string]string {
	types := `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/xl/workbook.xml" ContentType="` + xlsxCTPrefix + `sheet.main+xml"/>` +
		`<Override PartName="/xl/styles.xml" ContentType="` + xlsxCTPrefix + `styles+xml"/>`
	workbook := `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="` + xlsxNS + `" xmlns:r="` + xlsxRelNS + `"><sheets>`
	rels := `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="` + xlsxPkgRelNS + `">`
	parts := map[string]string{}
	for i, sheet := range sheets {
		n := i + 1
		types += fmt.Sprintf(`<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="%sworksheet+xml"/>`, n, xlsxCTPrefix)
		workbook += fmt.Sprintf(`<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, xmlSafe(sheet.Name), n, n)
		rels += fmt.Sprintf(`<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>`, n, xlsxRelNS, n)
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", n)] = sheetXML(sheet)
	}
	rels += fmt.Sprintf(`<Relationship Id="rId%d" Type="%s/styles" Target="styles.xml"/></Relationships>`, len(sheets)+1, xlsxRelNS)
	parts["[Content_Types].xml"] = types + `</Types>`
	parts["_rels/.rels"] = `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="` + xlsxPkgRelNS + `">` +
		`<Relationship Id="rId1" Type="` + xlsxRelNS + `/officeDocument" Target="xl/workbook.xml"/></Relationships>`
	parts["xl/workbook.xml"] = workbook + `</sheets></workbook>`
	parts["xl/_rels/workbook.xml.rels"] = rels
	parts["xl/styles.xml"] = xlsxStyles
	return parts
}

// writeReviewXLSX writes the Resource Hygiene workbook. It is built with the
// standard library only; parts are written in a fixed order for reproducible
// output.
func writeReviewXLSX(w io.Writer, report reviewReport) error {
	return writeWorkbook(w, reviewSheets(report))
}

// writeWorkbook writes the sheets as a SpreadsheetML workbook.
func writeWorkbook(w io.Writer, sheets []excelSheet) error {
	parts := workbookParts(sheets)
	order := []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml"}
	for i := range sheets {
		order = append(order, fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1))
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range order {
		f, err := z.Create(name)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(f, parts[name]); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func xmlSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == 9 || r == 10 || r == 13 || r >= 32 {
			return r
		}
		return -1
	}, s)
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func excelCol(n int) string {
	var out string
	for n > 0 {
		n--
		out = string(rune('A'+n%26)) + out
		n /= 26
	}
	return out
}

func excelColumnWidth(header string) int {
	switch header {
	case "Observed state", "Inference", "Limitations", "Read-only verification",
		"Reference value", "Target value", "Container or path", "Notes":
		return 54
	default:
		return 22
	}
}

func sheetXML(sheet excelSheet) string {
	maxCols := 1
	for _, row := range sheet.Rows {
		if len(row) > maxCols {
			maxCols = len(row)
		}
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="` + xlsxNS + `"><sheetViews><sheetView workbookViewId="0">` +
		`<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>` +
		`<sheetFormatPr defaultRowHeight="16"/><cols>`)
	for col := 1; col <= maxCols; col++ {
		header := ""
		if len(sheet.Rows) > 0 && col <= len(sheet.Rows[0]) {
			header = sheet.Rows[0][col-1].Text
		}
		b.WriteString(fmt.Sprintf(`<col min="%d" max="%d" width="%d" customWidth="1"/>`, col, col, excelColumnWidth(header)))
	}
	b.WriteString(`</cols><sheetData>`)
	for i, row := range sheet.Rows {
		b.WriteString(fmt.Sprintf(`<row r="%d">`, i+1))
		style := ""
		if i == 0 {
			style = ` s="1"`
		}
		for j, cell := range row {
			ref := excelCol(j+1) + strconv.Itoa(i+1)
			switch {
			case cell.Number:
				b.WriteString(`<c r="` + ref + `"` + style + `><v>` + cell.Text + `</v></c>`)
			case cell.Text == "":
				continue // an empty cell; its status column explains why
			default:
				b.WriteString(`<c r="` + ref + `"` + style + ` t="inlineStr"><is><t xml:space="preserve">` +
					xmlSafe(safeSpreadsheetText(cell.Text)) + `</t></is></c>`)
			}
		}
		b.WriteString(`</row>`)
	}
	b.WriteString(`</sheetData>`)
	if sheet.Filter {
		b.WriteString(fmt.Sprintf(`<autoFilter ref="A1:%s%d"/>`, excelCol(maxCols), len(sheet.Rows)))
	}
	b.WriteString(`</worksheet>`)
	return b.String()
}
