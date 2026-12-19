package main

import (
	"io/fs"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

var externalFontReference = regexp.MustCompile(`(?i)fonts\.(googleapis|gstatic)\.com|@import\s+url\(\s*["']?https?:`)

// Pages and stylesheets the dashboard serves must not reference an external
// font service; the browser would otherwise contact it on every page view.
func TestDashboardAssetsReferenceNoExternalFonts(t *testing.T) {
	for _, root := range []string{"templates", "static"} {
		err := fs.WalkDir(os.DirFS(root), ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			body, err := os.ReadFile(root + "/" + path)
			if err != nil {
				return err
			}
			if loc := externalFontReference.FindString(string(body)); loc != "" {
				t.Errorf("%s/%s references an external font service: %q", root, path, loc)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestDashboardPagesRequestNoExternalResources loads the main pages in headless
// Chrome with every external host unresolvable and asserts the page requests
// nothing outside the dashboard. Opt-in like the other browser tests:
//
//	OPSCART_BROWSER_TESTS=1 go test ./cmd/opscart-dashboard -run NoExternalResources
func TestDashboardPagesRequestNoExternalResources(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	_, mux := incidentsBrowserFixture(t)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	cmd := exec.Command(node, "testdata/no_external_resources_browser.mjs", ts.URL, chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic")
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil || strings.Contains(string(out), "FAIL") {
		t.Fatalf("browser checks failed: %v", err)
	}
}
