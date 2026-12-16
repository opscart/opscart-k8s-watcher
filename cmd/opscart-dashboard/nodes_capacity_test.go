package main

import (
	"strings"
	"testing"
)

func TestResourceShareUnknownAndZeroDenominators(t *testing.T) {
	cases := []struct {
		name  string
		share resourceShare
		known bool
		text  string
	}{
		{"normal", cpuShare(1, 4, true), true, "25%"},
		{"zero allocatable", cpuShare(1, 0, true), false, "Unknown"},
		{"requests not reported", cpuShare(0, 4, false), false, "Unknown"},
		{"zero requests known", cpuShare(0, 4, true), true, "0%"},
		{"over allocatable", memShare(20, 16, true), true, "125%"},
	}
	for _, c := range cases {
		if c.share.Known() != c.known || c.share.PctText() != c.text {
			t.Errorf("%s: known=%v text=%q", c.name, c.share.Known(), c.share.PctText())
		}
	}
}

func TestResourceShareOverAllocatableKeepsExactValue(t *testing.T) {
	s := memShare(20, 16, true)
	if !s.Over() || s.BarPct() != 100 || s.Tone() != "over" {
		t.Fatalf("bar must clamp to 100 and be flagged: %+v", s)
	}
	if !strings.Contains(s.Label(), "20.0 of 16.0 GiB") || !strings.Contains(s.Label(), "over allocatable") {
		t.Fatalf("exact values lost: %s", s.Label())
	}
}

func TestResourceShareExactTextNamesRequestsNotUsage(t *testing.T) {
	label := cpuShare(1.5, 4, true).Label()
	if !strings.Contains(label, "CPU requests 38% of allocatable") || strings.Contains(strings.ToLower(label), "usage") {
		t.Fatalf("label = %q", label)
	}
	if got := cpuShare(1, 0, true).Exact(); !strings.Contains(got, "allocatable not reported") {
		t.Fatalf("zero allocatable must be stated, got %q", got)
	}
}

func TestResourceShareAggregationSkipsNodesWithoutEvidence(t *testing.T) {
	pool := cpuShare(0, 0, false).add(cpuShare(2, 4, true)).add(cpuShare(0, 8, false))
	if !pool.Known() || pool.Allocatable != 4 || pool.Requested != 2 {
		t.Fatalf("a node without request evidence must not add allocatable: %+v", pool)
	}
	if empty := cpuShare(0, 0, false).add(cpuShare(0, 8, false)); empty.Known() {
		t.Fatal("pool with no request evidence must be unknown")
	}
}
