package main

import (
	"cmp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

const (
	compareSortStatus = "status"
	compareSortName   = "name"
	compareSortKind   = "kind"
)

var compareSorts = []string{compareSortStatus, compareSortName, compareSortKind}

// matches applies every filter; a row must pass all of them.
func (f compareFilter) matches(r compareRow) bool {
	switch {
	case f.Search != "" && !strings.Contains(strings.ToLower(r.Name), strings.ToLower(f.Search)),
		f.Kind != "" && string(r.Kind) != f.Kind,
		f.Status != "" && string(r.Status) != f.Status,
		f.Health != "" && string(r.Health) != f.Health,
		f.DiffOnly && !r.Status.drift(),
		f.Field != "" && !slices.ContainsFunc(r.Differences, func(d compareDifference) bool {
			return d.ID == compare.FieldID(f.Field)
		}):
		return false
	}
	return true
}

// filterCompareRows returns the matching rows in the requested order. Kind
// and name identify a row, so every order is total.
func filterCompareRows(rows []compareRow, filter compareFilter, order string) []compareRow {
	out := make([]compareRow, 0, len(rows))
	for _, r := range rows {
		if filter.matches(r) {
			out = append(out, r)
		}
	}
	kinds := compare.Kinds()
	byKind := func(a, b compareRow) int {
		return cmp.Compare(slices.Index(kinds, a.Kind), slices.Index(kinds, b.Kind))
	}
	byName := func(a, b compareRow) int { return cmp.Compare(a.Name, b.Name) }
	byStatus := func(a, b compareRow) int {
		return cmp.Compare(slices.Index(compareStatuses, a.Status), slices.Index(compareStatuses, b.Status))
	}
	keys := []func(a, b compareRow) int{byStatus, byKind, byName}
	switch order {
	case compareSortName:
		keys = []func(a, b compareRow) int{byName, byKind}
	case compareSortKind:
		keys = []func(a, b compareRow) int{byKind, byName}
	}
	slices.SortFunc(out, func(a, b compareRow) int {
		for _, key := range keys {
			if n := key(a, b); n != 0 {
				return n
			}
		}
		return 0
	})
	return out
}
