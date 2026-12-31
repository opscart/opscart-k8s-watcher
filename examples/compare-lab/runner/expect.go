package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// comparison is one entry of expected/comparisons.json.
type comparison struct {
	ID                  string               `json:"id"`
	Profiles            []string             `json:"profiles"`
	Rows                string               `json:"rows"`
	Reference           string               `json:"reference"` // cluster/namespace
	Target              string               `json:"target"`
	Namespaces          []string             `json:"namespaces"`
	RowsByKind          map[compare.Kind]int `json:"rows_by_kind"`
	DifferencesOnlyRows int                  `json:"differences_only_rows"`
	Summary             compare.Summary      `json:"summary"`
}

// expectedRow is one workload of a *.rows.json file. States and Differences
// are independent of the engine: they transcribe the laboratory's design.
type expectedRow struct {
	ID            string                `json:"id"`
	Kind          compare.Kind          `json:"kind"`
	Name          string                `json:"name"`
	Pairing       compare.Pairing       `json:"pairing"`
	Configuration compare.Configuration `json:"configuration"`
	Differences   []string              `json:"differences"`
	Health        compare.HealthStatus  `json:"health"`
	States        []compare.HealthState `json:"states"`
	Reasons       []compare.Reason      `json:"reasons"`
	Protected     []compare.FieldID     `json:"protected"`
	Limitations   []compare.Category    `json:"limitations"`
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

func loadComparisons(dir, profile string) ([]comparison, error) {
	var all []comparison
	if err := readJSON(filepath.Join(dir, "comparisons.json"), &all); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(c comparison) bool { return !slices.Contains(c.Profiles, profile) }), nil
}

func loadRows(dir, name string) ([]expectedRow, error) {
	var rows []expectedRow
	err := readJSON(filepath.Join(dir, name+".rows.json"), &rows)
	return rows, err
}

func loadCanaries(dir string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "canaries.txt"))
	return strings.Fields(string(data)), err
}

// describe names a difference as the expected files do: the field, then the
// container, probe and nothing that depends on engine-internal item names.
func describe(d compare.Difference) string {
	parts := []string{string(d.Field)}
	if d.Location.Container != "" {
		parts = append(parts, string(d.Location.ContainerType)+":"+d.Location.Container)
	}
	if d.Location.Probe != "" {
		parts = append(parts, d.Location.Probe)
	}
	return strings.Join(parts, " ")
}

// check returns every way result departs from the expectation.
func check(want comparison, rows []expectedRow, result *compare.Result) []string {
	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if result.Summary != want.Summary {
		fail("summary = %+v, want %+v", result.Summary, want.Summary)
	}
	for i, scope := range []compare.Scope{result.Reference, result.Target} {
		if string(scope.NamespaceState) != want.Namespaces[i] {
			fail("namespace %s is %s, want %s", scope.Namespace, scope.NamespaceState, want.Namespaces[i])
		}
	}
	for _, e := range result.Evidence {
		if e.Completeness != compare.CompletenessComplete {
			fail("evidence for %s is %s (%s / %s)", e.Resource, e.Completeness, e.Reference.Availability, e.Target.Availability)
		}
	}

	byKind := map[compare.Kind]int{}
	actual := map[string]compare.Workload{}
	differing := 0
	for _, w := range result.Workloads {
		byKind[w.Kind]++
		actual[string(w.Kind)+"/"+w.Name] = w
		if w.Configuration == compare.ConfigurationDifferent ||
			w.Pairing == compare.PairingReferenceOnly || w.Pairing == compare.PairingTargetOnly {
			differing++
		}
	}
	for _, kind := range compare.Kinds() {
		if byKind[kind] != want.RowsByKind[kind] {
			fail("%s rows = %d, want %d", kind, byKind[kind], want.RowsByKind[kind])
		}
	}
	if differing != want.DifferencesOnlyRows {
		fail("differences-only rows = %d, want %d", differing, want.DifferencesOnlyRows)
	}

	for _, row := range rows {
		key := string(row.Kind) + "/" + row.Name
		w, ok := actual[key]
		if !ok {
			fail("%s %s: missing row", row.ID, key)
			continue
		}
		delete(actual, key)
		for _, p := range checkRow(row, w) {
			fail("%s %s: %s", row.ID, key, p)
		}
	}
	for key := range actual {
		fail("%s: unexpected row", key)
	}
	slices.Sort(problems)
	return problems
}

func checkRow(want expectedRow, w compare.Workload) []string {
	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if w.Pairing != want.Pairing || w.Configuration != want.Configuration {
		fail("%s/%s, want %s/%s", w.Pairing, w.Configuration, want.Pairing, want.Configuration)
	}
	var differences []string
	for _, d := range w.Differences {
		differences = append(differences, describe(d))
		if slices.Contains(want.Protected, d.Field) &&
			(d.Reference.State != compare.ValueProtected || d.Target.State != compare.ValueProtected ||
				d.Reference.Text != "" || d.Target.Text != "") {
			fail("%s is not protected", d.Field)
		}
	}
	slices.Sort(differences)
	if !slices.Equal(differences, slices.Sorted(slices.Values(want.Differences))) {
		fail("differences = %q, want %q", differences, want.Differences)
	}
	if want.Pairing == compare.PairingPaired && !w.Coverage.Complete {
		fail("coverage is incomplete: %+v", w.Unavailable)
	}
	if w.Health.Status != want.Health {
		fail("health = %s, want %s", w.Health.Status, want.Health)
	}
	if want.States != nil {
		var states []compare.HealthState
		for _, side := range []*compare.SideHealth{w.Health.Reference, w.Health.Target} {
			if side != nil {
				states = append(states, side.State)
			}
		}
		if !slices.Equal(states, want.States) {
			fail("states = %q, want %q", states, want.States)
		}
	}
	if !slices.Equal(w.Reasons, want.Reasons) {
		fail("reasons = %q, want %q", w.Reasons, want.Reasons)
	}
	for _, c := range want.Limitations {
		if !slices.Contains(w.Coverage.Limitations, c) {
			fail("limitation %s is not reported", c)
		}
	}
	return problems
}
