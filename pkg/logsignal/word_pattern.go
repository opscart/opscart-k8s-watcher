package logsignal

import (
	"regexp"
	"strings"
)

// wordPattern is a pattern every match of which holds one of words, in lower
// case when the pattern ignores case. Most records hold none of them, and
// looking for a word is many times cheaper than running a pattern over a
// long record. The words never decide a match: TestPatternWords derives from
// each pattern that it cannot match without one.
type wordPattern struct {
	re    *regexp.Regexp
	words []string // none: the pattern always runs
	fold  bool
}

func withWords(expr string, words ...string) wordPattern {
	return wordPattern{regexp.MustCompile(expr), words, strings.Contains(expr, "(?i")}
}

// possible reports whether s holds a word a match needs.
func (p wordPattern) possible(s string) bool {
	if len(p.words) == 0 {
		return true
	}
	if p.fold {
		if strings.Contains(s, "ſ") {
			return true // a pattern that ignores case reads it as an s, ToLower does not
		}
		s = strings.ToLower(s)
	}
	return containsAny(s, p.words...)
}

func (p wordPattern) MatchString(s string) bool { return p.possible(s) && p.re.MatchString(s) }

func (p wordPattern) FindSubmatch(b []byte) [][]byte {
	if !p.possible(string(b)) {
		return nil
	}
	return p.re.FindSubmatch(b)
}

func (p wordPattern) FindStringSubmatch(s string) []string {
	if !p.possible(s) {
		return nil
	}
	return p.re.FindStringSubmatch(s)
}

func (p wordPattern) FindAllStringSubmatch(s string, n int) [][]string {
	if !p.possible(s) {
		return nil
	}
	return p.re.FindAllStringSubmatch(s, n)
}

func (p wordPattern) FindAllStringSubmatchIndex(s string, n int) [][]int {
	if !p.possible(s) {
		return nil
	}
	return p.re.FindAllStringSubmatchIndex(s, n)
}

func (p wordPattern) ReplaceAllString(s, with string) string {
	if !p.possible(s) {
		return s
	}
	return p.re.ReplaceAllString(s, with)
}
