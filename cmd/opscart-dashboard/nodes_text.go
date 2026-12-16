package main

import "unicode/utf8"

// boundedText is a possibly long, externally supplied string. Short values
// render inline; long ones render a truncated preview with the full value
// behind a native disclosure so nothing is lost and nothing overflows.
type boundedText struct {
	Short, Full string
	Long        bool
}

func bound(s string, limit int) boundedText {
	if utf8.RuneCountInString(s) <= limit {
		return boundedText{Short: s, Full: s}
	}
	runes := []rune(s)
	return boundedText{Short: string(runes[:limit]), Full: s, Long: true}
}

func boundAll(items []string, limit int) []boundedText {
	out := make([]boundedText, 0, len(items))
	for _, s := range items {
		out = append(out, bound(s, limit))
	}
	return out
}
