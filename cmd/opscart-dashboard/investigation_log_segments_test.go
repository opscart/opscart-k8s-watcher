package main

import (
	"fmt"
	"strings"
	"testing"
)

func segmentOf(open bool, records ...string) logSegment {
	s := strings.Join(records, "\n")
	if !open {
		s += "\n"
	}
	return newLogSegment([]byte(s), open)
}

func TestJoinSegments(t *testing.T) {
	at := func(n int, text string) string { return fmt.Sprintf("2026-01-01T00:00:%02dZ %s", n, text) }
	big := strings.Repeat("a", runtimeFragment) + " Caused by: x"
	cases := []struct {
		name  string
		a, b  logSegment
		whole bool
		match overlapMatch
		want  []string
	}{
		{"overlap", segmentOf(false, at(1, "a"), at(2, "b"), at(3, "c")), segmentOf(false, at(2, "b"), at(3, "c"), at(4, "d")), false,
			overlapProven, []string{at(1, "a"), at(2, "b"), at(3, "c"), at(4, "d")}},
		{"no shared record", segmentOf(false, at(1, "a"), at(2, "b")), segmentOf(false, at(8, "a"), at(9, "b")), false, overlapNone, nil},
		{"distinct records with one timestamp are kept", segmentOf(false, at(1, "a"), at(2, "b"), at(2, "c")), segmentOf(false, at(1, "a"), at(2, "b"), at(2, "c"), at(2, "d")), false,
			overlapProven, []string{at(1, "a"), at(2, "b"), at(2, "c"), at(2, "d")}},
		{"repeated equal records are kept", segmentOf(false, at(1, "a"), at(2, "x"), at(2, "x")), segmentOf(false, at(1, "a"), at(2, "x"), at(2, "x"), at(2, "x"), at(3, "d")), false,
			overlapProven, []string{at(1, "a"), at(2, "x"), at(2, "x"), at(2, "x"), at(3, "d")}},
		{"one timestamp proves nothing", segmentOf(false, at(1, "a"), at(2, "x")), segmentOf(false, at(2, "x"), at(3, "d")), false, overlapAmbiguous, nil},
		{"several alignments", segmentOf(false, at(2, "x"), at(2, "x"), at(2, "x")), segmentOf(false, at(2, "x"), at(2, "x"), at(2, "x"), at(3, "d")), false, overlapAmbiguous, nil},
		{"same message at other times", segmentOf(false, at(1, "x"), at(2, "x")), segmentOf(false, at(3, "x"), at(4, "x")), false, overlapNone, nil},
		{"cut record is completed", segmentOf(true, at(1, "a"), at(2, "b"), at(3, "half")), segmentOf(false, at(1, "a"), at(2, "b"), at(3, "half and rest")), false,
			overlapProven, []string{at(1, "a"), at(2, "b"), at(3, "half and rest")}},
		{"cut record contradicts", segmentOf(true, at(1, "a"), at(2, "b"), at(3, "half")), segmentOf(false, at(1, "a"), at(2, "b"), at(3, "other")), false, overlapNone, nil},
		{"tail starts inside a fragmented record", segmentOf(false, at(1, "a"), at(2, big), at(3, "c"), at(4, "d")),
			segmentOf(false, at(2, " Caused by: x"), at(3, "c"), at(4, "d"), at(5, "e")), false,
			overlapProven, []string{at(1, "a"), at(2, big), at(3, "c"), at(4, "d"), at(5, "e")}},
		{"whole log repeated from its start", segmentOf(true, at(1, "x")), segmentOf(true, at(1, "x")), true, overlapProven, []string{at(1, "x")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, match := joinSegments(tc.a, tc.b, tc.whole)
			if match != tc.match {
				t.Fatalf("match %d, want %d", match, tc.match)
			}
			if match == overlapProven && strings.TrimSuffix(string(got.data), "\n") != strings.Join(tc.want, "\n") {
				t.Fatalf("joined\n%s\nwant\n%s", got.data, strings.Join(tc.want, "\n"))
			}
		})
	}
}
