package logsignal

import (
	"regexp"
	"strings"
)

// A credential masked where a label names it may stand elsewhere in the same
// log without one: in a path, an address or a sentence. CredentialValues
// says which values a line labels, so that a caller sending an excerpt can
// remove them everywhere. It never decides what a label's own line shows.

var (
	userSecret  = regexp.MustCompile(`://[^/\s:@"'<>]*:([^\s"'<>]+)@`)
	schemeValue = regexp.MustCompile(`(?i)\b(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{6,})`)
	schemeWord  = regexp.MustCompile(`(?i)^(?:bearer|basic|digest|token)\s+`)
	// noValue is a value that stands for none, or the word with which a
	// sentence about a credential goes on.
	noValue    = regexp.MustCompile(`(?i)^(?:yes|no|true|false|null|nil|none|undefined|unknown|bearer|basic|digest|plain|login|and|or|the|for|from|with|was|has|not|must|cannot|could|should|are|is|authentication|authorization|verification|validation|exception|error|errors|failed|failure|failures|invalid|incorrect|wrong|empty|missing|expired|expires|rejected|denied|refused|required|revoked|disabled|provided|configured|specified|supplied|set|reset|changed|found|used|mismatch|called|command|method|mechanism|unauthorized|forbidden|permission|access|unable|cannot|required|timeout|timed|unavailable|does|did|endpoint|service|server|request|refresh|lookup|file|user|username|password|passwords|secret|token|key|credentials?|warn|warning|info|debug|fatal|critical|\d{1,5}|.{1,2})$`)
	nextField  = regexp.MustCompile(`\s\w+\s*=\s*$`)
	filesystem = regexp.MustCompile(`^(?:/[\w.@-]+){2,}/?$`)
)

const nameBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."

// CredentialValues are the values of the credentials that line labels, as it
// spells them. Of an unquoted value it takes the first word, whole and up to
// a delimiter, since either may be the credential.
func CredentialValues(line string) []string {
	line = plain(line)
	var out []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value != "" && !strings.ContainsAny(value[:1], "<[${%(*") && !noValue.MatchString(value) && !filesystem.MatchString(value) {
			out = append(out, value)
		}
	}
	value := func(rest string) {
		rest = schemeWord.ReplaceAllString(strings.TrimLeft(rest, " \\"), "")
		if rest == "" {
			return
		}
		if q := rest[0]; q == '"' || q == '\'' || q == '`' {
			if end := strings.IndexByte(rest[1:], q); end >= 0 {
				add(strings.TrimRight(rest[1:1+end], `\`))
				return
			}
			rest = rest[1:]
		}
		if end := strings.IndexAny(rest, " \t"); end >= 0 {
			rest = rest[:end]
		}
		add(strings.TrimRight(rest, `"'.,;:!?)]}\`))
		if end := strings.IndexAny(rest, `,;&"')]}\`); end >= 0 {
			add(rest[:end])
		}
	}
	lower := strings.ToLower(line)
	for _, l := range credentialLabels {
		if !containsAny(lower, l.needs...) {
			continue
		}
		for _, at := range l.re.FindAllStringIndex(line, maxValues) {
			before := strings.TrimRight(line[:at[0]], nameBytes)
			if strings.HasSuffix(before, "/") && strings.HasSuffix(strings.TrimSpace(line[at[0]:at[1]]), ":") {
				continue // a file's path, and what is wrong with the file
			}
			if strings.HasSuffix(before, "=") && nextField.MatchString(line[at[0]:at[1]]) {
				continue // "operation=acquire_token dependency=": the word is a value itself
			}
			if l.holds == nil || l.holds(line[:at[1]], line[at[1]:]) {
				value(line[at[1]:])
			}
		}
	}
	for _, re := range []*regexp.Regexp{userSecret, schemeValue} {
		for _, m := range re.FindAllStringSubmatch(line, maxValues) {
			add(m[1])
		}
	}
	for _, at := range signedParam.FindAllStringIndex(line, maxValues) {
		_, v, _ := strings.Cut(line[at[0]:at[1]], "=")
		add(v)
	}
	return out
}
