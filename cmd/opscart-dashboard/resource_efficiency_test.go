package main

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func reviewFixture() *analyzer.WasteAudit {
	return &analyzer.WasteAudit{
		ScannedAt: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC),
		StalePods: []analyzer.StalePod{{Name: "crash", Namespace: "alpha", Kind: analyzer.StalePodZombie}},
		OrphanedPVCs: []analyzer.OrphanedPVC{
			{Name: "data", Namespace: "alpha", Status: analyzer.PVCBoundNoPod, RequestKnown: true, RequestedBytes: 2 << 30},
			{Name: "data", Namespace: "beta", Status: analyzer.PVCNeverBound},
		},
		StaleJobs:            []analyzer.StaleJob{{Name: "history", Namespace: "alpha", IsCronJob: true, JobStatus: "NeverScheduled"}, {Name: "history", Namespace: "alpha", IsCronJob: true, JobStatus: "NoHistoryLimit"}},
		ZeroReplicaWorkloads: []analyzer.ZeroReplicaWorkload{{Name: "off", Namespace: "alpha", Kind: "Deployment"}},
		OldReplicaSets:       []analyzer.OldReplicaSet{{Name: "rollout", Namespace: "alpha", OwnerDeployment: "web"}},
	}
}

func TestReviewModelEvidenceAndIdentity(t *testing.T) {
	m := buildReviewModel("one", "context-one", reviewFixture(), availReporting, time.Now())
	if len(m.Resources) != 5 || m.Findings != 6 || m.ZeroReplicas != 1 || m.Storage.KnownBytes != 2<<30 || m.Storage.Unknown != 1 {
		t.Fatalf("model counts: %+v", m)
	}
	if m.Storage.Label() != "2 GiB" || m.Storage.Status() != "Partial" {
		t.Fatal(m.Storage.Label(), m.Storage.Status())
	}
	var history int
	for _, r := range m.Resources {
		if r.Name == "crash" {
			t.Fatal("operational failure duplicated")
		}
		if r.Name == "history" {
			history = len(r.Findings)
		}
		if r.Name == "data" && r.Namespace == "beta" && r.Capacity != "Unknown" {
			t.Fatal("missing capacity became zero")
		}
		if r.Command != "" && !strings.Contains(r.Command, "--context 'context-one'") {
			t.Fatalf("unscoped command %s", r.Command)
		}
	}
	if history != 2 {
		t.Fatalf("multiple findings lost: %d", history)
	}
	m2 := buildReviewModel("two", "context-two", reviewFixture(), availReporting, time.Now())
	if m2.Cluster != "two" || strings.Contains(m2.Resources[0].Command, "context-one") {
		t.Fatal("cluster isolation lost")
	}
}

func TestReviewReportFiltersAndSelection(t *testing.T) {
	m := buildReviewModel("one", "context-one", reviewFixture(), availReporting, time.Now())
	storage, _ := buildReviewReport(m, map[string][]string{"category": {"Storage"}, "namespace": {"alpha"}})
	if len(storage.Resources) != 1 || len(storage.Rows) != 1 || storage.Storage.KnownBytes != 2<<30 {
		t.Fatalf("storage filter: %+v", storage)
	}
	var selected string
	for _, r := range m.Resources {
		if r.Name == "history" {
			selected = r.Token
		}
	}
	report, err := buildReviewReport(m, map[string][]string{"selected": {selected}, "evidence": {m.EvidenceToken()}, "category": {"Storage"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Resources) != 1 || len(report.Rows) != 2 || report.Resources[0].Name != "history" {
		t.Fatalf("selection did not include all findings: %+v", report)
	}
	zero, _ := buildReviewReport(m, map[string][]string{"zero": {"true"}})
	if len(zero.Resources) != 1 || zero.Resources[0].Name != "off" {
		t.Fatal("zero-replica filter")
	}
}

func TestReviewExportIncludesAllMatchingPagesAndUnknownAge(t *testing.T) {
	audit := &analyzer.WasteAudit{}
	for i := 0; i < 30; i++ {
		audit.OldReplicaSets = append(audit.OldReplicaSets, analyzer.OldReplicaSet{
			Name: fmt.Sprintf("revision-%02d", i), Namespace: "app", OwnerDeployment: "web",
		})
	}
	audit.StaleJobs = []analyzer.StaleJob{{
		Name: "completed", Namespace: "app", JobStatus: "Completed", CompletionTimeKnown: true, AgeDays: 7,
	}}
	m := buildReviewModel("one", "one", audit, availReporting, time.Now())
	report, _ := buildReviewReport(m, map[string][]string{"category": {"Retention"}})
	if len(report.Resources) != 31 || len(report.Rows) != 31 {
		t.Fatalf("export omitted another page: %d resources", len(report.Resources))
	}
	for _, row := range report.Rows {
		if row.Resource.Name == "completed" {
			if row.Resource.AgeKnown || reviewRowCells(row, report)[reviewColumn("Resource age (days)")].Text != "" {
				t.Fatal("completion age was mislabeled resource age")
			}
		}
		if row.Resource.Kind == "ReplicaSet" && row.Resource.Owner != "web" {
			t.Fatal("ReplicaSet owner missing")
		}
	}
}

func TestReviewExportsAreSafeAndValid(t *testing.T) {
	audit := reviewFixture()
	audit.DetectorWarnings = []analyzer.WasteDetectorWarning{{Category: "PVC check", Error: "token=synthetic-secret"}}
	audit.OrphanedPVCs = append(audit.OrphanedPVCs, analyzer.OrphanedPVC{Name: "=SUM(1,2)", Namespace: "<script>"})
	m := buildReviewModel("one", "context-one", audit, availStale, time.Now())
	report, _ := buildReviewReport(m, nil)
	var csvbuf bytes.Buffer
	if err := writeReviewCSV(&csvbuf, report); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(bytes.NewReader(csvbuf.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(report.Rows)+1 {
		t.Fatal("CSV row granularity")
	}
	found := false
	for _, r := range records {
		if r[reviewColumn("Resource")] == "'=SUM(1,2)" {
			found = true
		}
	}
	if !found {
		t.Fatal("CSV formula not protected")
	}
	var htmlbuf bytes.Buffer
	if err := writeReviewHTML(&htmlbuf, report); err != nil {
		t.Fatal(err)
	}
	html := htmlbuf.String()
	if !strings.Contains(html, "HISTORICAL EVIDENCE") || !strings.Contains(html, "&lt;script&gt;") || strings.Contains(html, "<script>") || strings.Contains(html, "https://") {
		t.Fatal("HTML stale/offline/escaping failure")
	}
	if strings.Contains(html, "synthetic-secret") || strings.Contains(csvbuf.String(), "synthetic-secret") {
		t.Fatal("sensitive detector error exposed")
	}
	var xlsx bytes.Buffer
	if err := writeReviewXLSX(&xlsx, report); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(xlsx.Bytes()), int64(xlsx.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, file := range z.File {
		names[file.Name] = true
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(file.Name, ".xml") {
			decoder := xml.NewDecoder(bytes.NewReader(content))
			for {
				_, err := decoder.Token()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("invalid %s: %v", file.Name, err)
				}
			}
		}
		if file.Name == "xl/worksheets/sheet2.xml" {
			s := string(content)
			if !strings.Contains(s, `<v>2147483648</v>`) || !strings.Contains(s, `state="frozen"`) || !strings.Contains(s, `autoFilter`) {
				t.Fatal("XLSX typed data or usability missing")
			}
		}
	}
	if len(names) != 11 || !names["xl/worksheets/sheet6.xml"] || !names["xl/styles.xml"] {
		t.Fatalf("workbook structure: %v", names)
	}
}

func TestReviewUnavailableDoesNotBecomeZero(t *testing.T) {
	m := buildReviewModel("one", "one", nil, availUnavailable, time.Now())
	if m.Coverage != "Audit unavailable" || m.Storage.Label() != "Unknown" {
		t.Fatalf("unavailable evidence became a healthy zero: %+v", m)
	}
	partial := buildReviewModel("one", "one", &analyzer.WasteAudit{
		DetectorWarnings: []analyzer.WasteDetectorWarning{{Category: "PVCs", Error: "forbidden"}},
	}, availReporting, time.Now())
	if partial.Storage.Label() != "Unknown" {
		t.Fatalf("incomplete PVC evidence became zero storage: %s", partial.Storage.Label())
	}
}

func TestReviewCSVFormulaAndQuoting(t *testing.T) {
	for _, value := range []string{"=SUM(1,2)", " +1", "\t@cmd", "-2"} {
		if got := safeSpreadsheetText(value); !strings.HasPrefix(got, "'") {
			t.Fatalf("formula not protected: %q", got)
		}
	}
	m := buildReviewModel("one", "one", reviewFixture(), availReporting, time.Now())
	report, _ := buildReviewReport(m, nil)
	report.Rows[0].Finding.Observed = "line one, \"quoted\"\nline two"
	var out bytes.Buffer
	if err := writeReviewCSV(&out, report); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&out).ReadAll()
	if err != nil || records[1][reviewColumn("Observed state")] != report.Rows[0].Finding.Observed {
		t.Fatalf("CSV escaping changed evidence: %v", err)
	}
}

func reviewColumn(header string) int {
	for i, h := range reviewHeaders {
		if h == header {
			return i
		}
	}
	panic("unknown report column " + header)
}
