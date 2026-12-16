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
	if !strings.Contains(label,
		"CPU requests 38% of allocatable") || strings.Contains(strings.ToLower(label), "usage") {
		t.Fatalf("label = %q", label)
	}
	if got := cpuShare(1, 0, true).Exact(); !strings.Contains(got, "allocatable not reported") {
		t.Fatalf("zero allocatable must be stated, got %q", got)
	}
}

func TestResourceShareAggregation(t *testing.T) {
	tests := []struct {
		name         string
		a, b         resourceShare
		known        bool
		req, alloc   float64
		over, zeroOK bool
	}{
		{name: "complete evidence", a: cpuShare(1, 4, true), b: cpuShare(3, 4, true), known: true,
			req: 4, alloc: 8},
		{name: "missing denominator", a: cpuShare(1, 4, true), b: cpuShare(3, 0, true)},
		{name: "unknown request evidence", a: cpuShare(1, 4, true), b: cpuShare(0, 8, false)},
		{name: "unknown first member", a: cpuShare(0, 8, false), b: cpuShare(1, 4, true)},
		{name: "legitimate zero requests", a: cpuShare(0, 4, true), b: cpuShare(0, 4, true),
			known: true, alloc: 8},
		{name: "over allocation", a: cpuShare(6, 4, true), b: cpuShare(3, 4, true), known: true,
			req: 9, alloc: 8, over: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.a.add(tc.b)
			if got.Known() != tc.known || got.Over() != tc.over {
				t.Fatalf("known=%v over=%v: %+v", got.Known(), got.Over(), got)
			}
			if tc.known && (got.Requested != tc.req || got.Allocatable != tc.alloc) {
				t.Fatalf("sums = %+v", got)
			}
			if !tc.known && (got.PctText() != "Unknown" || got.Requested != 0 || got.Allocatable != 0) {
				t.Fatalf("incomplete evidence leaked partial numbers: %+v (%s)", got, got.PctText())
			}
		})
	}
}

func TestResourceShareAggregationIsIndependentPerResource(t *testing.T) {
	cpu := cpuShare(1, 4, true).add(cpuShare(3, 0, true))
	mem := memShare(2, 8, true).add(memShare(2, 8, true))
	if cpu.Known() || !mem.Known() || mem.PctText() != "25%" {
		t.Fatalf("cpu=%+v mem=%+v", cpu, mem)
	}
}
