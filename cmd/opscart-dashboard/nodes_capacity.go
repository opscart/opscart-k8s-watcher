package main

import (
	"fmt"
	"math"
)

// resourceShare is a node's (or pool's) declared pod requests against
// Node.Status.Allocatable for one resource. Requests are what pods asked the
// scheduler for, never runtime usage. Allocatable is the schedulable amount,
// not the node's raw capacity (see NodeInfoFromNode in pkg/analyzer, whose
// "Capacity" fields are read from Status.Allocatable).
type resourceShare struct {
	Requested, Allocatable float64
	// RequestKnown is false when no per-node request evidence was acquired,
	// so a zero Requested is not mistaken for "nothing requested".
	RequestKnown bool
	Unit, Kind   string
	decimals     int
}

func cpuShare(requested, allocatable float64, known bool) resourceShare {
	return resourceShare{Requested: requested, Allocatable: allocatable, RequestKnown: known,
		Unit: "cores", Kind: "CPU", decimals: 2}
}

func memShare(requested, allocatable float64, known bool) resourceShare {
	return resourceShare{Requested: requested, Allocatable: allocatable, RequestKnown: known,
		Unit: "GiB", Kind: "Memory", decimals: 1}
}

// Known reports whether a percentage can be computed. A missing or zero
// allocatable denominator is unknown, never 0%.
func (s resourceShare) Known() bool { return s.RequestKnown && s.Allocatable > 0 }

func (s resourceShare) Pct() float64 {
	if !s.Known() {
		return 0
	}
	return s.Requested / s.Allocatable * 100
}

// BarPct is the filled width, clamped so a node requesting more than it can
// allocate does not overflow its track; the exact value stays in the text.
func (s resourceShare) BarPct() float64 { return math.Min(s.Pct(), 100) }

func (s resourceShare) Over() bool { return s.Known() && s.Pct() > 100 }

func (s resourceShare) PctText() string {
	if !s.Known() {
		return "Unknown"
	}
	return fmt.Sprintf("%.0f%%", s.Pct())
}

// Tone drives the bar color: normal, high (>=85%), over (>100%).
func (s resourceShare) Tone() string {
	switch {
	case s.Over():
		return "over"
	case s.Known() && s.Pct() >= 85:
		return "high"
	default:
		return "ok"
	}
}

func (s resourceShare) value(v float64) string {
	return fmt.Sprintf("%.*f", s.decimals, v)
}

// Exact is the precise requested and allocatable pair, used as accessible
// text for the bar.
func (s resourceShare) Exact() string {
	switch {
	case !s.RequestKnown:
		return "Requests not reported"
	case s.Allocatable <= 0:
		return fmt.Sprintf("%s %s requested · allocatable not reported", s.value(s.Requested), s.Unit)
	}
	return fmt.Sprintf("%s of %s %s", s.value(s.Requested), s.value(s.Allocatable), s.Unit)
}

// Label is the full accessible name of the bar.
func (s resourceShare) Label() string {
	if !s.Known() {
		return s.Kind + " requests unknown: " + s.Exact()
	}
	label := fmt.Sprintf("%s requests %s of allocatable: %s", s.Kind, s.PctText(), s.Exact())
	if s.Over() {
		label += " (over allocatable)"
	}
	return label
}

// add combines two shares of the same resource. A pool percentage needs
// request and allocatable evidence from every member, so the sum stays known
// only while all members are. One member missing either side makes the pool
// unknown for this resource, with no partial numbers kept, instead of dividing
// partial requests by partial capacity. Callers combine CPU and memory
// independently, starting from the first member.
func (s resourceShare) add(o resourceShare) resourceShare {
	if !s.Known() || !o.Known() {
		s.Requested, s.Allocatable, s.RequestKnown = 0, 0, false
		return s
	}
	s.Requested += o.Requested
	s.Allocatable += o.Allocatable
	return s
}
