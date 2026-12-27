package main

import (
	"bytes"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// logSegment is one contiguous part of a run's log, held only while the run
// is analyzed. Nothing may be concluded across two segments: what the
// application wrote between them was not read.
type logSegment struct {
	data    []byte
	capped  bool // the read stopped at its byte limit
	open    bool // the last record has no line ending
	dropped int  // leading records left out because they may be fragments
}

func newLogSegment(data []byte, capped bool) logSegment {
	return logSegment{data: data, capped: capped, open: len(data) > 0 && data[len(data)-1] != '\n'}
}

// records are the segment's terminated records without line endings, and the
// unterminated one that ends it, if any.
func (s logSegment) records() (full [][]byte, rest []byte) {
	full = bytes.Split(s.data, []byte("\n"))
	last := len(full) - 1
	if s.open {
		rest = full[last]
	}
	return full[:last], rest
}

// appendSegment adds the segment a later read returned. It joins the last
// one only where the two demonstrably overlap; otherwise both stay apart.
// whole says that the last segment was a response below its limit, so a
// later read of the same log can only start with it.
func appendSegment(segments []logSegment, next logSegment, whole bool, cov *logCoverage) []logSegment {
	last := len(segments) - 1
	joined, match := joinSegments(segments[last], next, whole)
	if match == overlapProven {
		segments[last] = joined
		return segments
	}
	if match == overlapAmbiguous {
		cov.Gap = gapUncertain
	} else if cov.Gap == gapNone {
		cov.Gap = gapUnexamined
	}
	return append(segments, next.withoutFirst())
}

// withoutFirst leaves out the first record of a tail that joins nothing.
// The container runtime stores a record above 16 KiB in fragments and a tail
// counts fragments, so a tail can start inside a record, and that fragment
// carries a timestamp like any complete record.
func (s logSegment) withoutFirst() logSegment {
	if i := bytes.IndexByte(s.data, '\n'); i >= 0 && i+1 < len(s.data) {
		s.data, s.dropped = s.data[i+1:], s.dropped+1
	}
	return s
}

type overlapMatch int

const (
	overlapNone overlapMatch = iota
	overlapProven
	overlapAmbiguous
)

// joinSegments joins b to a where the two hold the same records, in order
// and with their timestamps: the records that end a start b, or b lies
// wholly inside a, as the newest lines do when they reach their limit before
// the end of a tail that reached its own. Equal records alone do not prove
// it: an application may repeat a message within one timestamp. An overlap is
// proven when exactly one alignment fits and it spans two different
// timestamps, which cannot recur in a log written in time order, or when a is
// a whole log that b repeats from its start.
func joinSegments(a, b logSegment, whole bool) (logSegment, overlapMatch) {
	ar, cut := a.records()
	br, bcut := b.records()
	if whole {
		if ok, inside := alignedAt(ar, cut, br, bcut, 0, 0); ok && !inside {
			b.dropped = a.dropped
			return b, overlapProven
		}
	}
	// A tail may start with a fragment of a record that a holds in full.
	for skip := 0; skip <= 1 && skip < len(br); skip++ {
		at, fits, inside := -1, 0, false
		for p := skip; p < len(ar); p++ {
			ok, in := alignedAt(ar, cut, br, bcut, p, skip)
			if !ok {
				continue
			}
			if fits++; fits > 1 {
				return logSegment{}, overlapAmbiguous
			}
			at, inside = p, in
		}
		switch {
		case fits == 0:
			continue
		case !spansTime(ar[at:min(len(ar), at+len(br)-skip)]):
			return logSegment{}, overlapAmbiguous
		case inside && !b.capped:
			// b was read later and to the log's end, yet a goes on after it:
			// the log changed between the reads.
			return logSegment{}, overlapAmbiguous
		case inside:
			return a, overlapProven // b adds nothing
		}
		b.dropped = a.dropped
		if at == 0 && skip == 0 {
			return b, overlapProven // b holds all of a
		}
		head, rest := recordsSize(ar[:at]), b.data[recordsSize(br[:skip]):]
		joined := make([]byte, 0, head+len(rest))
		b.data = append(append(joined, a.data[:head]...), rest...)
		return b, overlapProven
	}
	return logSegment{}, overlapNone
}

// alignedAt reports that from ar[p] and br[skip] on, both segments hold the
// same records until one of them ends; cut and bcut are the records their
// limits cut. inside says that b ends first.
func alignedAt(ar [][]byte, cut []byte, br [][]byte, bcut []byte, p, skip int) (ok, inside bool) {
	mine, theirs := ar[p:], br[skip:]
	n := min(len(mine), len(theirs))
	for i := range n {
		if !bytes.Equal(mine[i], theirs[i]) {
			return false, false
		}
	}
	switch {
	case len(mine) > n:
		if n == 0 || !bytes.HasPrefix(mine[n], bcut) {
			return false, false
		}
		inside = true
	case len(theirs) > n:
		if !bytes.HasPrefix(theirs[n], cut) {
			return false, false
		}
	case len(bcut) < len(cut):
		// Both end in the same record, or b before it.
		if !bytes.HasPrefix(cut, bcut) {
			return false, false
		}
		inside = n > 0 && bcut != nil
	case !bytes.HasPrefix(bcut, cut):
		return false, false
	}
	if skip == 0 {
		return true, inside
	}
	_, whole, _ := logsignal.SplitTimestamp(ar[p-1])
	_, fragment, dated := logsignal.SplitTimestamp(br[0])
	return dated && len(fragment) < len(whole) && bytes.HasSuffix(whole, fragment), inside
}

func spansTime(records [][]byte) bool {
	var first time.Time
	for _, r := range records {
		at, _, dated := logsignal.SplitTimestamp(r)
		switch {
		case !dated:
		case first.IsZero():
			first = at
		case !at.Equal(first):
			return true
		}
	}
	return false
}

func recordsSize(records [][]byte) int {
	n := 0
	for _, r := range records {
		n += len(r) + 1
	}
	return n
}

// times are the kubelet times of the segment's first and last dated records.
func (s logSegment) times() (first, last time.Time) {
	records, _ := s.records()
	for _, r := range records {
		if at, _, dated := logsignal.SplitTimestamp(r); dated {
			first = at
			break
		}
	}
	for i := len(records) - 1; i >= 0; i-- {
		if at, _, dated := logsignal.SplitTimestamp(records[i]); dated {
			return first, at
		}
	}
	return first, first
}
