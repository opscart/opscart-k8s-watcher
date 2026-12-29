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
	// noCredential is a value that stands for none.
	noCredential = regexp.MustCompile(`(?i)^(?:yes|no|true|false|null|nil|none|undefined|unknown|bearer|basic|digest)$`)
	// afterCredential is a word with which a sentence about a credential
	// goes on. Only where a field or an option gives it is it a value.
	afterCredential = regexp.MustCompile(`(?i)^(?:plain|login|and|or|the|for|from|with|was|has|not|must|cannot|could|should|are|is|authentication|authorization|verification|validation|exception|error|errors|failed|failure|failures|invalid|incorrect|wrong|empty|missing|expired|expires|rejected|denied|refused|required|revoked|disabled|provided|configured|specified|supplied|set|reset|changed|found|used|mismatch|called|command|method|mechanism|unauthorized|forbidden|permission|access|unable|timeout|timed|unavailable|does|did|endpoint|service|server|request|refresh|lookup|file|user|username|password|passwords|secret|token|key|credentials?|warn|warning|info|debug|fatal|critical)$`)
	shortNumber     = regexp.MustCompile(`^\d{1,5}$`)
	// numberLabel ends in a word for one credential, as "tokens=" does not.
	numberLabel = regexp.MustCompile(`(?i)(?:password|passwd|pwd|passphrase|passcode|(?:^|[^a-z])(?:pw|pass|pin|otp|secret|token|key))["'\\)\]]*\s*(?:=>|[=:]|is|was)?\s*["'\\]*$`)
	nextField   = regexp.MustCompile(`\s\w+\s*=\s*$`)
	filesystem  = regexp.MustCompile(`^(?:/[\w.@-]+){2,}/?$`)
)

const nameBytes = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-."

// Credential is a value that a line gives as one. Weak is one that text also
// holds by chance: a short number or word, or a word failures are told with.
type Credential struct {
	Value string
	Weak  bool
}

// CredentialValues are the credentials that line labels, as it spells them.
// Of an unquoted value it takes the first word, whole and up to a delimiter,
// since either may be the credential.
func CredentialValues(line string) []Credential {
	line = plain(line)
	var out []Credential
	// stated tells a value from a sentence that goes on.
	add := func(value string, stated bool) {
		value = strings.TrimSpace(value)
		if value == "" || strings.ContainsAny(value[:1], "<[${%(*") || noCredential.MatchString(value) || filesystem.MatchString(value) {
			return
		}
		weak := len(value) < 3 || shortNumber.MatchString(value) || afterCredential.MatchString(value)
		if !weak || stated {
			out = append(out, Credential{value, weak})
		}
	}
	value := func(label, rest string) {
		stated := strings.HasSuffix(strings.TrimRight(label, " \\\"'"), "=")
		rest = schemeWord.ReplaceAllString(strings.TrimLeft(rest, " \\"), "")
		if rest == "" {
			return
		}
		number := numberLabel.MatchString(label)
		each := func(v string) { add(v, stated && !shortNumber.MatchString(v) || number && shortNumber.MatchString(v)) }
		if q := rest[0]; q == '"' || q == '\'' || q == '`' {
			stated = true
			if end := strings.IndexByte(rest[1:], q); end >= 0 {
				each(strings.TrimRight(rest[1:1+end], `\`))
				return
			}
			rest = rest[1:]
		}
		if end := strings.IndexAny(rest, " \t"); end >= 0 {
			rest = rest[:end]
		}
		each(strings.TrimRight(rest, `"'.,;:!?)]}\`))
		if end := strings.IndexAny(rest, `,;&"')]}\`); end >= 0 {
			each(rest[:end])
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
				value(line[at[0]:at[1]], line[at[1]:])
			}
		}
	}
	for _, c := range commandCredentials(line) {
		add(line[c.From:c.To], true)
	}
	for _, m := range userSecret.FindAllStringSubmatch(line, maxValues) {
		add(m[1], true)
	}
	for _, m := range schemeValue.FindAllStringSubmatch(line, maxValues) {
		add(m[1], false)
	}
	for _, at := range signedParam.FindAllStringIndex(line, maxValues) {
		_, v, _ := strings.Cut(line[at[0]:at[1]], "=")
		add(v, true)
	}
	for _, at := range shortCode.FindAllStringSubmatchIndex(line, maxValues) {
		add(line[at[3]:at[1]], true)
	}
	return out
}
