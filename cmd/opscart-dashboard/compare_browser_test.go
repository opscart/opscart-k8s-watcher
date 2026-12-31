package main

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// TestCompareBrowser drives the Compare page in headless Chrome against
// synthetic snapshots, and reads the files its export buttons download.
// Opt-in, like the other browser tests. OPSCART_COMPARE_SCREENSHOTS keeps the
// screenshots.
func TestCompareBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	srv, clusters := compareServer(t, "east", "west", "north")
	_, shopClusters := compareShop(t)
	for name, cluster := range shopClusters {
		clusters[name].publish(cluster.runtime.ClusterState().Latest().Resources())
	}
	srv.states["north"] = &dashboardState{ctx: "north"}
	// /__test/change alters a changed workload between a review and its export.
	handler := http.NewServeMux()
	handler.Handle("/", srv.newMux())
	handler.HandleFunc("/__test/change", func(http.ResponseWriter, *http.Request) {
		resources := clusters["west"].runtime.ClusterState().Latest().Resources()
		changed := slices.Clone(resources.Deployments)
		for i, d := range changed {
			if d.Name == "checkout" {
				changed[i] = d.DeepCopy()
				changed[i].Spec.Template.Spec.Containers[0].Image = "registry.example.test/shop/app:1.6.0"
			}
		}
		resources.Deployments = changed
		clusters["west"].publish(resources)
	})
	ts := httptest.NewServer(handler)
	defer ts.Close()

	shots := os.Getenv("OPSCART_COMPARE_SCREENSHOTS")
	if shots == "" {
		shots = t.TempDir()
	}
	downloads := t.TempDir()
	cmd := exec.Command(node, "testdata/compare_browser.mjs", ts.URL, chrome, t.TempDir(), shots, downloads)
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}

	// The browser exported the changed workloads.
	files, _ := filepath.Glob(filepath.Join(downloads, "*.csv"))
	if len(files) != 1 {
		t.Fatalf("CSV downloads = %v", files)
	}
	file, err := os.Open(files[0])
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	records, err := csv.NewReader(file).ReadAll()
	if err != nil || len(records) != 7 {
		t.Fatalf("downloaded records = %d, %v; want the header and 6 differences", len(records), err)
	}
	files, _ = filepath.Glob(filepath.Join(downloads, "*.xlsx"))
	if len(files) != 1 {
		t.Fatalf("Excel downloads = %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if sheets := workbookText(t, data); len(sheets) != 3 || len(sheets[1]) != 6 {
		t.Fatalf("downloaded workbook: %d sheets, want 3 with 5 workloads", len(sheets))
	}
}
