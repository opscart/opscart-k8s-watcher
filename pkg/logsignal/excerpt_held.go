package logsignal

import (
	"regexp"
	"slices"
	"strings"
)

// Text the caller's disclosure policy answers for. Read as prose, a status
// code beside the word "password" is masked, and a login that happens to be
// an ordinary word is sent. The policy recognizes both by their place in a
// message; they are taken out of the line before the general rules see it
// and put back once those are done. Which forms qualify is the policy's
// matter: this package knows no product and no address.
//
// Held text gets no privilege: where a rule masks or withholds the words
// around it, it goes with them.

// Span is a part of a line and the text that takes its place.
type Span struct {
	From, To int
	Text     string
}

// ExcerptRules is what a policy recognizes in an excerpt. Its functions
// return spans of the line they are given; one that overlaps an earlier span
// is ignored.
type ExcerptRules struct {
	// Fixed finds what clients and servers print in a fixed form. It runs
	// first, so it must admit no value an application could have chosen.
	Fixed func(line string) []Span
	// Named finds names, with what stands for each outside the cluster. It
	// runs when credentials are masked.
	Named func(line string) []Span
	// Word vouches for a word outside the closed vocabulary. It is not asked
	// about a clause that concerns a credential or a word that looks generated.
	Word func(word string) bool
}

// Held text is one character of the braille block while the rules run. No
// log message needs those, and free drops them from what a log holds, so no
// log can stand for held text.
const (
	firstHeld = '\u2800'
	maxHeld   = 256
)

var heldToken = regexp.MustCompile(`^[\x{2800}-\x{28FF}]+(?:/[\x{2800}-\x{28FF}])?(?::\d{1,5})?[.:!?…]*$`)

func free(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= firstHeld && r < firstHeld+maxHeld {
			return -1
		}
		return r
	}, text)
}

type holder struct{ texts []string }

func (h *holder) hold(text string) string {
	if len(h.texts) == maxHeld {
		return redacted
	}
	h.texts = append(h.texts, text)
	return string(firstHeld + rune(len(h.texts)-1))
}

func (h *holder) take(line string, find func(string) []Span) string {
	if find == nil {
		return line
	}
	return replaceSpans(line, find(line), h.hold)
}

// replaceSpans puts what with makes of each span's text in its place. One
// that overlaps an earlier span is ignored.
func replaceSpans(line string, spans []Span, with func(string) string) string {
	slices.SortStableFunc(spans, func(a, b Span) int { return a.From - b.From })
	var out strings.Builder
	last := 0
	for _, s := range spans {
		if s.From < last || s.To <= s.From || s.To > len(line) {
			continue
		}
		out.WriteString(line[last:s.From])
		out.WriteString(with(s.Text))
		last = s.To
	}
	return out.String() + line[last:]
}

func (h *holder) restore(line string) string {
	for i, text := range h.texts {
		line = strings.ReplaceAll(line, string(firstHeld+rune(i)), text)
	}
	return line
}

// RedactExcerpt is RedactCredentials for a line that already passed
// ExcerptLine: what fixed finds is not read as a credential again.
func RedactExcerpt(line string, fixed func(string) []Span) (string, []string) {
	var h holder
	text, withheld := RedactCredentials(h.take(plain(free(line)), fixed))
	return h.restore(text), withheld
}

// PlainWord reports a word of the closed vocabulary, which names no person,
// product or business object.
func PlainWord(word string) bool { return plainWord(word) }

// NamesCredential reports a text about a credential: what else it says may
// be the credential's value.
func NamesCredential(text string) bool { return namesCredential(text) }
