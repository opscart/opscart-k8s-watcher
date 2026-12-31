package main

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"strings"
	"testing"
)

func compareExportLinks(t *testing.T, handler http.Handler, query string) (csvPath, xlsxPath string) {
	t.Helper()
	body := compareBody(t, handler, "/compare?"+query, http.StatusOK)
	m := compareCSVLink.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no CSV link")
	}
	csvPath = html.UnescapeString(m[1])
	return csvPath, strings.Replace(csvPath, ".csv", ".xlsx", 1)
}

// workbookText returns each sheet's cell texts, row by row.
func workbookText(t *testing.T, data []byte) [][][]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var sheets [][][]string
	for n := 1; ; n++ {
		f, err := z.Open("xl/worksheets/sheet" + string(rune('0'+n)) + ".xml")
		if err != nil {
			return sheets
		}
		body, err := io.ReadAll(f)
		if err != nil {
			t.Fatal(err)
		}
		var sheet struct {
			Rows []struct {
				Cells []struct {
					Value string `xml:"v"`
					Text  string `xml:"is>t"`
				} `xml:"c"`
			} `xml:"sheetData>row"`
		}
		if err := xml.Unmarshal(body, &sheet); err != nil {
			t.Fatal(err)
		}
		var rows [][]string
		for _, row := range sheet.Rows {
			var cells []string
			for _, c := range row.Cells {
				cells = append(cells, c.Value+c.Text)
			}
			rows = append(rows, cells)
		}
		sheets = append(sheets, rows)
	}
}

func TestCompareExports(t *testing.T) {
	srv, _ := compareShop(t)
	mux := srv.newMux()
	csvPath, xlsxPath := compareExportLinks(t, mux, compareShopQuery)

	w := compareGet(t, mux, csvPath)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "opscart-compare-orders-vs-orders-") {
		t.Fatalf("CSV export = %d %v", w.Code, w.Header())
	}
	csvBody := w.Body.String()
	records, err := csv.NewReader(strings.NewReader(csvBody)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	column := map[string]int{}
	for i, name := range records[0] {
		column[name] = i
	}
	workloads, fields := map[string]bool{}, map[string]int{}
	for _, record := range records[1:] {
		workloads[record[column["Workload"]]] = true
		fields[record[column["Workload"]]]++
		for _, cell := range record {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Errorf("cell %q can be read as a formula", cell)
			}
		}
	}
	if len(workloads) != 32 || fields["worker"] != 2 || !workloads["legacy"] || !workloads["adopted"] {
		t.Errorf("exported %d workloads with %d worker records, want every page and field", len(workloads), fields["worker"])
	}
	if !strings.Contains(csvBody, "'"+compareFormula) {
		t.Error("the formula is missing or was not neutralized")
	}

	w = compareGet(t, mux, xlsxPath)
	if w.Code != http.StatusOK {
		t.Fatalf("XLSX export = %d %s", w.Code, w.Body)
	}
	sheets := workbookText(t, w.Body.Bytes())
	if len(sheets) != 3 || len(sheets[1]) != 33 || len(sheets[2]) != 9 {
		t.Fatalf("sheets = %d; want Summary, 32 workloads and 8 differences", len(sheets))
	}
	var all strings.Builder
	for _, sheet := range sheets {
		for _, row := range sheet {
			all.WriteString(strings.Join(row, "|") + "\n")
		}
	}
	mustContain(t, all.String(), "Total workloads|32", "Changed|5", "'"+compareFormula, "Protected|Protected",
		"Evidence: Deployments, target|current")
	for _, secret := range []string{compareCanaryRef, compareCanaryTgt} {
		if strings.Contains(csvBody, secret) || strings.Contains(all.String(), secret) {
			t.Errorf("an export contains %q", secret)
		}
	}
}

func TestCompareExportScope(t *testing.T) {
	srv, clusters := compareShop(t)
	mux := srv.newMux()

	t.Run("filtered rows of every page", func(t *testing.T) {
		csvPath, _ := compareExportLinks(t, mux, compareShopQuery+"&q=steady&page=2")
		records, err := csv.NewReader(compareGet(t, mux, csvPath).Body).ReadAll()
		if err != nil || len(records) != 26 {
			t.Fatalf("records = %d, %v; want the header and 25", len(records), err)
		}
	})
	t.Run("needs a reviewed result", func(t *testing.T) {
		for _, path := range []string{compareCSVPath, compareCSVPath + "?" + compareShopQuery} {
			if w := compareGet(t, mux, path); w.Code != http.StatusBadRequest {
				t.Errorf("%s = %d, want 400", path, w.Code)
			}
		}
	})
	t.Run("changed since review", func(t *testing.T) {
		csvPath, xlsxPath := compareExportLinks(t, mux, compareShopQuery)
		clusters["west"].publish(compareResources([]string{"orders"}, compareDeployment("orders", "new", nil)))
		for _, path := range []string{csvPath, xlsxPath} {
			w := compareGet(t, mux, path)
			if w.Code != http.StatusConflict || w.Header().Get("Content-Disposition") != "" {
				t.Errorf("%s = %d %v, want a refusal", path, w.Code, w.Header())
			}
		}
		rev := csvPath[strings.Index(csvPath, "rev=")+4:]
		rev, _, _ = strings.Cut(rev, "&")
		body := compareBody(t, mux, "/compare?"+compareShopQuery+"&rev="+rev, http.StatusOK)
		mustContain(t, body, "The inventory changed since you last looked")
	})
}

func TestCompareCell(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@x": "'@x", "  =1": "'  =1", "\tx": "'\tx",
		"\nx": "'\nx", "\x00=1": "'\x00=1", "|x": "'|x", "1.4.0": "1.4.0", "": "",
	} {
		if got := compareCell(in); got != want {
			t.Errorf("compareCell(%q) = %q, want %q", in, got, want)
		}
	}
}
