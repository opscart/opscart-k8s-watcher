package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The README and the documents it is split into must not link to missing
// files or images.
func TestReadmeAndDocsLinksResolve(t *testing.T) {
	root := filepath.Join("..", "..")
	link := regexp.MustCompile(`\]\(([^)#\s]+)(#[^)]*)?\)|src="([^"]+)"`)
	files := []string{"README.md", "docs/Installation.md", "docs/Dashboard-Features.md", "docs/Capacity-Simulation.md", "docs/CLI.md", "docs/Upgrade-v1.18.0.md"}
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range link.FindAllStringSubmatch(string(raw), -1) {
			target := m[1]
			if target == "" {
				target = m[3]
			}
			if strings.HasPrefix(target, "http") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, filepath.Dir(file), target)); err != nil {
				t.Errorf("%s links to missing %s", file, target)
			}
		}
	}
}
