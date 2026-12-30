package main

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// excerptSecret is a credential value in lower case. A weak one, such as a
// short number, is also text that a failure needs; see weakPlace. A handed
// one is known as a whole and masked before any rule that keeps text.
type excerptSecret struct {
	value  string
	weak   bool
	handed bool
}

// excerptSecrets are the credentials the log read for one excerpt gives
// anywhere. Each is removed from the whole excerpt, also where nothing
// labels it. They live as long as the excerpt is built.
type excerptSecrets []excerptSecret

// policyLabel is a mask or alias, whose own letters are no text of the log.
var policyLabel = regexp.MustCompile(`\[(?:[A-Z][A-Z_ ]*(?:[_-][A-Z0-9]+)?|(?:object|arguments|environment|address|encoded value|private key) (?:omitted|withheld)|redacted)\]`)

func findExcerptSecrets(data []byte) excerptSecrets {
	var out excerptSecrets
	at := map[string]int{}
	put := func(value string, weak, handed bool) {
		value = asciiLower(value)
		if len(value) < 2 {
			return // stands everywhere
		}
		if i, known := at[value]; known {
			out[i].weak, out[i].handed = out[i].weak && weak, out[i].handed || handed
			return
		}
		at[value] = len(out)
		out = append(out, excerptSecret{value, weak, handed})
	}
	// Of several words, some are masked as unknown and the rest would stay.
	add := func(value string, weak bool) { put(value, weak, strings.Contains(value, " ")) }
	for _, c := range logsignal.HandedCredentials(string(data)) {
		put(c.Value, c.Weak, true)
		put(url.PathEscape(c.Value), c.Weak, true)
	}
	for _, line := range strings.Split(string(data), "\n") {
		for _, c := range logsignal.CredentialValues(line) {
			add(c.Value, c.Weak)
			if decoded, err := url.PathUnescape(c.Value); err == nil {
				add(decoded, c.Weak)
			}
			add(url.PathEscape(c.Value), c.Weak)
			// The user:password of basic authorization.
			if decoded, err := base64.StdEncoding.DecodeString(c.Value); err == nil {
				if _, password, ok := strings.Cut(string(decoded), ":"); ok {
					for _, p := range logsignal.CredentialValues("password=" + password) {
						add(p.Value, p.Weak)
					}
				}
			}
		}
	}
	// Longest first: one value may hold another.
	slices.SortStableFunc(out, func(a, b excerptSecret) int { return len(b.value) - len(a.value) })
	return out
}

// doubtfulWords are the words that may be credentials by their place in some
// line. They are masked only where they are no ordinary word, as "acquire"
// is in "token acquire failed", so no vocabulary may vouch for them.
func doubtfulWords(data []byte) map[string]bool {
	out := map[string]bool{}
	for _, w := range logsignal.WordsAfterCredentials(string(data)) {
		out[strings.ToLower(w)] = true
	}
	return out
}

func (s excerptSecrets) has(value string) bool {
	value = asciiLower(value)
	return slices.ContainsFunc(s, func(e excerptSecret) bool { return e.value == value })
}

// redact masks every value in text that already passed the general rules.
func (s excerptSecrets) redact(text string) string {
	for _, e := range s {
		text = e.redact(text)
	}
	return text
}

// redact masks a value of at least six bytes also inside words. A shorter
// one must stand on its own, and a weak one where a value would.
func (e excerptSecret) redact(text string) string {
	var out strings.Builder
	last := 0
	for _, at := range e.places(text) {
		out.WriteString(text[last:at[0]] + "[REDACTED]")
		last = at[1]
	}
	return out.String() + text[last:]
}

// spans are the places of the handed values in a line, for the rules that
// run before words are judged.
func (s excerptSecrets) spans(line string) []logsignal.Span {
	var out []logsignal.Span
	for _, e := range s {
		if e.handed && !e.weak {
			for _, at := range e.places(line) {
				out = append(out, logsignal.Span{From: at[0], To: at[1], Text: "[REDACTED]"})
			}
		}
	}
	return out
}

// next is the first place of the value at or after from, and its end. The
// words of a handed one may be joined in another way than by one space.
func (e excerptSecret) next(lower string, from int) (int, int) {
	first, rest, several := strings.Cut(e.value, " ")
	if !e.handed || !several {
		first, rest = e.value, ""
	}
	for {
		i := strings.Index(lower[from:], first)
		if i < 0 {
			return -1, -1
		}
		i += from
		end := i + len(first)
		found := true
		for word := range strings.FieldsSeq(rest) {
			gap := len(lower[end:]) - len(strings.TrimLeft(lower[end:], " \t_+-"))
			if found = gap > 0 && strings.HasPrefix(lower[end+gap:], word); !found {
				break
			}
			end += gap + len(word)
		}
		if found {
			return i, end
		}
		from = i + 1
	}
}

func (e excerptSecret) places(text string) [][2]int {
	lower := asciiLower(text)
	if i, _ := e.next(lower, 0); i < 0 {
		return nil
	}
	kept := policyLabel.FindAllStringIndex(text, -1)
	if e.weak {
		for _, code := range logsignal.DiagnosticCodes(text) {
			kept = append(kept, []int{code.From, code.To})
		}
	}
	var out [][2]int
	for from := 0; ; {
		i, end := e.next(lower, from)
		if i < 0 {
			break
		}
		inside := slices.ContainsFunc(kept, func(span []int) bool { return i < span[1] && span[0] < end })
		joined := i > 0 && wordByte(lower[i-1]) || end < len(lower) && wordByte(lower[end])
		if inside || joined && (e.weak || len(e.value) < 6) || e.weak && !weakPlace(e.value, lower[:i], lower[end:]) {
			from = i + 1
			continue
		}
		out = append(out, [2]int{i, end})
		from = end
	}
	return out
}

var (
	// countedBefore and countedAfter mark a number that a failure states:
	// a port, status, line, exit code, count, duration, date or version.
	countedBefore = regexp.MustCompile(`(?:\b(?:ports?|lines?|codes?|status|statuscode|exit|exited|http(?:/\d(?:\.\d)?)?|errno|error|errors|returned|returns|pid|uid|gid|sqlstate|attempts?|retry|retries|after|version|revision|generation|partition|offset|column|row|signal|active|idle|total|waiting|max|min|size|count|limit)["']?[\s=:#(]*|[\d\w.)\]]:|\d[-.,]|\bv)$`)
	countedAfter  = regexp.MustCompile(`^(?:[.,:-]\d|%|\s?(?:ns|ms|s|sec|secs|seconds?|m|min|mins|minutes?|h|hours?|days?|bytes?|[kmgt]i?b?|retries|attempts?|times|connections?|replicas?|nodes?|pods?|containers?|restarts?|errors?|failures?|rows?|lines?|of)\b|\s\([0-9a-z]{5}\))`)
	segmentEnd    = regexp.MustCompile(`^(?:[/?#"'\s,;)]|[.:](?:\s|$)|$)`)
)

// weakPlace reports a place where a weak value is one: a whole segment of a
// path, all of a quoted text or, for a number that counts nothing and a pair
// of letters that is no word, anywhere.
func weakPlace(value, before, after string) bool {
	if strings.HasSuffix(before, "/") && segmentEnd.MatchString(after) {
		return true
	}
	if n := len(before); n > 0 && after != "" && strings.IndexByte("\"'", before[n-1]) >= 0 && after[0] == before[n-1] {
		return true
	}
	if strings.Trim(value, "0123456789") == "" {
		return !countedBefore.MatchString(before) && !countedAfter.MatchString(after)
	}
	return len(value) < 3 && !logsignal.PlainWord(value)
}

// asciiLower keeps every byte at its place, which strings.ToLower does not.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c | 32
		}
	}
	return string(b)
}

func wordByte(b byte) bool { return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 0x80 }
