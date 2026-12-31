package main

import (
	"encoding/csv"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

const compareLabDir = "../../examples/compare-lab/expected/"

var (
	compareCSVLink = regexp.MustCompile(`href="(/compare/export\.csv\?[^"]+)"`)
	compareTileRe  = regexp.MustCompile(`data-status="([a-z-]*)"[^>]*><strong>(\d+)</strong>`)
)

type compareLabCase struct {
	ID         string          `json:"id"`
	Rows       string          `json:"rows"`
	Reference  string          `json:"reference"`
	Target     string          `json:"target"`
	Namespaces []string        `json:"namespaces"`
	Summary    compare.Summary `json:"summary"`
}

type compareLabRow struct {
	Kind          compare.Kind          `json:"kind"`
	Name          string                `json:"name"`
	Pairing       compare.Pairing       `json:"pairing"`
	Configuration compare.Configuration `json:"configuration"`
	Differences   []string              `json:"differences"`
	Health        compare.HealthStatus  `json:"health"`
}

func readLabJSON(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(compareLabDir + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

// TestCompareLaboratory checks a running dashboard that watches the three Kind
// clusters of examples/compare-lab against the laboratory's expectations,
// through its pages and CSV exports. Opt-in:
//
//	OPSCART_COMPARE_LAB_URL=http://127.0.0.1:18110 OPSCART_COMPARE_LAB_AUTH=user:password \
//	  go test ./cmd/opscart-dashboard -run CompareLaboratory -count=1 -v
func TestCompareLaboratory(t *testing.T) {
	base := os.Getenv("OPSCART_COMPARE_LAB_URL")
	if base == "" {
		t.Skip("set OPSCART_COMPARE_LAB_URL to check a dashboard on the comparison laboratory")
	}
	user, password, _ := strings.Cut(os.Getenv("OPSCART_COMPARE_LAB_AUTH"), ":")
	var cases []compareLabCase
	readLabJSON(t, "comparisons.json", &cases)
	canaryFile, err := os.ReadFile(compareLabDir + "canaries.txt")
	if err != nil {
		t.Fatal(err)
	}
	canaries := strings.Fields(string(canaryFile))
	get := func(t *testing.T, path string) string {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth(user, password)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d %v", path, resp.StatusCode, err)
		}
		for _, canary := range canaries {
			if strings.Contains(string(body), canary) {
				t.Errorf("GET %s discloses %s", path, canary)
			}
		}
		return string(body)
	}

	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			refCluster, refNS, _ := strings.Cut(c.Reference, "/")
			tgtCluster, tgtNS, _ := strings.Cut(c.Target, "/")
			selection := url.Values{"ref_cluster": {"kind-" + refCluster}, "ref_ns": {refNS},
				"tgt_cluster": {"kind-" + tgtCluster}, "tgt_ns": {tgtNS}, "size": {"200"}}
			page := get(t, "/compare?"+selection.Encode())

			tiles := map[string]int{}
			for _, m := range compareTileRe.FindAllStringSubmatch(page, -1) {
				tiles[m[1]], _ = strconv.Atoi(m[2])
			}
			s := c.Summary
			want := map[string]int{"": s.Total, "unchanged": s.Match, "changed": s.Different,
				"reference-only": s.ReferenceOnly, "target-only": s.TargetOnly, "incomplete": s.Incomplete}
			if n := s.NotComparable + s.Ambiguous; n > 0 {
				want["not-comparable"] = n
			}
			if len(tiles) != len(want) {
				t.Errorf("summary = %v, want %v", tiles, want)
			}
			for status, n := range want {
				if tiles[status] != n {
					t.Errorf("summary %q = %d, want %d", status, tiles[status], n)
				}
			}

			link := compareCSVLink.FindStringSubmatch(page)
			if link == nil {
				t.Fatal("no CSV export link")
			}
			records, err := csv.NewReader(strings.NewReader(get(t, html.UnescapeString(link[1])))).ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			checkLabCSV(t, c, records)
			t.Logf("%s: %d rows: %d unchanged, %d changed, %d reference only, %d target only, %d incomplete, %d not comparable",
				c.ID, tiles[""], tiles["unchanged"], tiles["changed"], tiles["reference-only"], tiles["target-only"],
				tiles["incomplete"], tiles["not-comparable"])
		})
	}
}

func checkLabCSV(t *testing.T, c compareLabCase, records [][]string) {
	t.Helper()
	column := map[string]int{}
	for i, name := range records[0] {
		column[name] = i
	}
	type actual struct {
		status, health string
		differences    []string
	}
	got := map[string]*actual{}
	for _, record := range records[1:] {
		value := func(name string) string { return record[column[name]] }
		if value("Reference namespace state") != c.Namespaces[0] || value("Target namespace state") != c.Namespaces[1] {
			t.Fatalf("namespace states = %s, %s, want %v",
				value("Reference namespace state"), value("Target namespace state"), c.Namespaces)
		}
		key := value("Kind") + "/" + value("Workload")
		row := got[key]
		if row == nil {
			row = &actual{status: value("Status"), health: value("Runtime health")}
			got[key] = row
		}
		if value("Record type") != "difference" {
			continue
		}
		parts := []string{value("Field ID")}
		if where := value("Container or path"); where != "" {
			container, _, _ := strings.Cut(where, " · ")
			if name, ok := strings.CutPrefix(container, "init container "); ok {
				parts = append(parts, "init:"+name)
			} else if name, ok := strings.CutPrefix(container, "container "); ok {
				parts = append(parts, "container:"+name)
			}
		}
		if strings.HasPrefix(value("Field ID"), "probe.") {
			probe, _, _ := strings.Cut(strings.ToLower(value("Field")), " ")
			parts = append(parts, probe)
		}
		row.differences = append(row.differences, strings.Join(parts, " "))
	}

	var rows []compareLabRow
	readLabJSON(t, c.Rows+".rows.json", &rows)
	if len(got) != len(rows) {
		t.Errorf("exported %d workloads, want %d", len(got), len(rows))
	}
	for _, want := range rows {
		key := string(want.Kind) + "/" + want.Name
		row := got[key]
		if row == nil {
			t.Errorf("%s is missing", key)
			continue
		}
		status := statusOf(compare.Workload{Pairing: want.Pairing, Configuration: want.Configuration}).Label()
		if row.status != status || row.health != compareHealthLabel(want.Health) {
			t.Errorf("%s = %s, health %s; want %s, health %s", key, row.status, row.health, status, compareHealthLabel(want.Health))
		}
		slices.Sort(row.differences)
		slices.Sort(want.Differences)
		if !slices.Equal(row.differences, want.Differences) {
			t.Errorf("%s differences = %q, want %q", key, row.differences, want.Differences)
		}
	}
}
