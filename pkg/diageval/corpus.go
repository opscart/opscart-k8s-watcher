package diageval

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

//go:embed testdata/corpus testdata/heldout.sha256
var fixtures embed.FS

const corpusRoot = "testdata/corpus"

// Load reads one set of the repository's corpus.
func Load(set Set) ([]Incident, error) {
	sub, err := fs.Sub(fixtures, path.Join(corpusRoot, string(set)))
	if err != nil {
		return nil, err
	}
	return load(sub, set)
}

// LoadPrivate reads the .inc files of a directory outside the repository.
func LoadPrivate(dir string) ([]Incident, error) { return load(os.DirFS(dir), Private) }

func load(dir fs.FS, set Set) ([]Incident, error) {
	names, err := fs.Glob(dir, "*.inc")
	if err != nil {
		return nil, err
	}
	var out []Incident
	seen := map[string]bool{}
	for _, name := range names {
		f, err := dir.Open(name)
		if err != nil {
			return nil, err
		}
		incidents, err := Parse(f, set)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		for _, in := range incidents {
			if seen[in.ID] {
				return nil, fmt.Errorf("%s: incident %s is defined twice", name, in.ID)
			}
			seen[in.ID] = true
		}
		out = append(out, incidents...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no incidents in the %s set", set)
	}
	return out, nil
}

// Digest identifies the content of the given sets, one line per file.
func Digest(sets ...Set) (string, error) {
	var lines []string
	for _, set := range sets {
		dir := path.Join(corpusRoot, string(set))
		names, err := fs.Glob(fixtures, dir+"/*.inc")
		if err != nil {
			return "", err
		}
		for _, name := range names {
			data, err := fixtures.ReadFile(name)
			if err != nil {
				return "", err
			}
			lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256(data), strings.TrimPrefix(name, corpusRoot+"/")))
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n") + "\n", nil
}

// Version is a short identifier of the whole corpus.
func Version() (string, error) {
	digest, err := Digest(Regression, Development, HeldOut)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(digest)))[:12], nil
}

// Mutate restates incidents under changes that alter no fact: line endings,
// colour codes, surrounding routine output and a repeated report. The
// results are generated, not further incidents, and are reported apart.
func Mutate(incidents []Incident) []Incident {
	var out []Incident
	for _, in := range incidents {
		if len(in.Primary) == 0 || in.Competing {
			continue
		}
		last := in.Primary[len(in.Primary)-1]
		add := func(name string, change func([]string) ([]string, int)) {
			m := in
			m.ID, m.Mutation, m.Logs = in.ID+"+"+name, name, slices.Clone(in.Logs)
			for i := range m.Logs {
				if m.Logs[i].Container == in.Container && m.Logs[i].Run == in.Run {
					lines, shift := change(m.Logs[i].Lines)
					m.Logs[i].Lines = lines
					m.Primary, m.Recovered = nil, nil
					for _, p := range in.Primary {
						m.Primary = append(m.Primary, p+shift)
					}
					for _, p := range in.Recovered {
						m.Recovered = append(m.Recovered, p+shift)
					}
					if name == "repeated" {
						for _, p := range in.Primary {
							m.Primary = append(m.Primary, p+len(in.TargetLog()))
						}
					}
				}
			}
			out = append(out, m)
		}
		each := func(f func(string) string) func([]string) ([]string, int) {
			return func(lines []string) ([]string, int) {
				c := slices.Clone(lines)
				for i := range c {
					c[i] = f(c[i])
				}
				return c, 0
			}
		}
		add("crlf", each(func(s string) string { return s + "\r" }))
		add("routine-output", func(lines []string) ([]string, int) {
			var head []string
			for i := range 40 {
				head = append(head, fmt.Sprintf("2026-12-21 00:00:%02d.000  INFO [main] c.e.Boot : step %d of 40 complete", i, i+1))
			}
			return append(head, lines...), len(head)
		})
		if len(in.Recovered) == 0 && in.Category != "multiple" && last == in.Primary[0] {
			add("repeated", func(lines []string) ([]string, int) {
				return append(slices.Clone(lines), lines...), 0
			})
		}
	}
	return out
}
