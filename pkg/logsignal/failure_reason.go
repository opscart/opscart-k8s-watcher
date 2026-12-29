package logsignal

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What a failure's own words state: whether they explain it at all, which
// part is help text, and the code, address and resource they name. Nothing
// here knows a product or an exception type.

var (
	// recordLead is one leading piece of log metadata before a message: a
	// time, a level, a bracketed thread or a process number.
	recordLead = regexp.MustCompile(`^(?:\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|\s?[+-]\d{2}:?\d{2}\b)?|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?|[IWEF]\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d+\s+[^\]\s]+\]|\[?(?i:trace|debug|info|notice|warn|warning|error|severe|fatal|critical|panic|emerg|alert|crit|abort(?:ed)?)\]?:?|(?:\[[^\]]{1,80}\])+:?|(?:PHP )?(?:Fatal|Parse|Recoverable fatal) error:|\d+#\d+:|\d{1,7}|---|-|\|)(?:\s+|$)`)
	// contextLabel is a bracketed request or correlation id before a message.
	contextLabel = regexp.MustCompile(`^\[[\w -]{1,40}: [^\]]{1,60}\]\s+`)
	// loggerName is the emitter before a message: "c.e.jobs.Runner : ",
	// "main.py - " or a dotted or slashed source reference alone.
	loggerColon = regexp.MustCompile(`^[\w$./\[\]-]+(?:\s*\[[^\]]*\])?\s+(?::|-)(?:\s+|$)`)
	loggerWord  = regexp.MustCompile(`^(?:[a-z_][\w$]*(?:\.[\w$]+)+|[\w./-]+\.\w{1,5}:\d+:?)\s+`)

	// guidance starts a sentence that points to help rather than explains.
	guidance  = regexp.MustCompile(`(?i)^\W*(?:visit|see|refer to|read|consult|check|learn|for (?:more|further|additional)|more (?:info|details|help)|to (?:learn|find out|troubleshoot)|documentation|help|details|further)\b`)
	sentence  = regexp.MustCompile(`[.!?;)]\s+|\n`)
	guideWord = regexp.MustCompile(`(?i)[\s,(;-]+(?:visit|see|see also|refer to|for (?:more|further) (?:info|information|details)[^:]*:?|more (?:info|information|details)[^:]*:?)\s*:?\s*$`)

	statedCode = []struct {
		needs string // any of these; the pattern matches nothing without one
		re    wordPattern
	}{
		{digits, withWords(`^\W*([A-Z]{1,10}-?\d{3,8})\b`)},
		{digits, withWords(`: ([A-Z]{2,10}-?\d{4,8}): `)},
		{"(", withWords(`\(([A-Za-z][A-Za-z0-9]{3,63})\) when calling`, "when calling")},
		{"", withWords(`\bapi error ([A-Z][A-Za-z0-9]{3,63}):`, "api error ")},
		{"", withWords(`(?i)\bsqlstate[:=]?\s*\[?([0-9A-Z]{5})\b`, "sqlstate")},
		{"", withWords(`(?i)\b(?:err(?:or)?[ _-]?(?:code|number)|reply-code)\s*[:=]?\s*'?([A-Za-z0-9_]{2,40})\b`, "code", "number")},
		{digits, withWords(`(?i)\bcode[:=]\s*'?(\d{2,6})\b`, "code")},
		{"", withWords(`^\W*([A-Z][A-Z_]{4,40})\s*[-:]?\s+[a-z"']`)},
		{"E", withWords(`\b(E[A-Z]{4,20})\b[: ]`)},
	}
	errorNumber = regexp.MustCompile(`^(?:[A-Z]{1,10}-?\d{3,8}|\d{2,6})$`)
	labelCode   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{2,63}$`)
	severityTag = map[string]bool{"FATAL": true, "ERROR": true, "PANIC": true, "SEVERE": true, "CRITICAL": true,
		"WARNING": true, "ABORT": true, "ABORTED": true, "FAILED": true, "DETAIL": true, "LINE": true, "HINT": true}

	// plainHost is an address without a scheme: a host with a port, or the
	// name after a word that introduces one.
	plainHost = withWords(`(?:^|[\s"'(@=])((?:\d{1,3}\.){3}\d{1,3}|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+):\d{2,5}\b|\b(?:ENOTFOUND|EAI_AGAIN|lookup|host|server at|target)[\s=]+["']?([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+)`, ":0", ":1", ":2", ":3", ":4", ":5", ":6", ":7", ":8", ":9", "ENOTFOUND", "EAI_AGAIN", "lookup", "host", "server at", "target")
	codeFile  = regexp.MustCompile(`\.(?:go|java|kt|py|js|ts|mjs|cs|rs|rb|php|c|cc|cpp|h|sh|conf|yaml|yml|json|toml|xml|ini)$`)

	// namedThing is a quoted name, a path or a setting key.
	namedThing = regexp.MustCompile("['\"`‘“]((?:\\.{1,2}/)?[A-Za-z0-9_$][A-Za-z0-9_./:$-]{1,119}|/[A-Za-z0-9_./-]{2,119})['\"`’”]|(?:^|[\\s=(])(/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+)|\\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\\b|\\b([a-z][a-z0-9]*(?:[_-][a-z0-9]+)*(?:[._][a-z0-9]+(?:[_-][a-z0-9]+)*)+(?:\\.[A-Z]\\w*)*)\\b")

	// statedStatus is an HTTP status given as the outcome.
	statedStatus = regexp.MustCompile(`(?i)\b(?:status|code|http|answered|returned|response)\b\D{0,12}\b[45]\d\d\b|\b[45]\d\d (?:[A-Z]|status)`)
	// attempt is a statement of what could not be done, whatever the verb.
	attempt = withWords(`(?i)\b(?:failed to|unable to|could ?not|couldn't|cannot|can't)\s+[a-z]{2,}\b`, "failed to", "unable to", "could", "cannot", "can't")
	// notResource are words in a compound label that describes the failure.
	notResource = map[string]bool{"error": true, "err": true, "exception": true, "failed": true, "failure": true, "invalid": true,
		"not": true, "denied": true, "code": true, "unauthorized": true, "forbidden": true, "unsupported": true, "status": true}

	// problem are words by which a record states that something is wrong.
	problem = regexp.MustCompile(`(?i)\b(?:not|no|never|cannot|can't|couldn't|won't|isn't|refus\w+|reject\w+|abort\w*|halt\w*|stopp\w+|fail(?:ed|ure|s)?|invalid|missing|unable|exceed\w*|mismatch\w*|den(?:ied|ies)|expired?|unknown|block\w*|locked|disabled|unsupported|lost|behind|corrupt\w*|broken|exhausted|unbound|conflict\w*|incompatible|unexpected|undefined|unavailable|unreachable|closed|suspended|revoked|violat\w+|too (?:many|large|long|old|small)|out of|only)\b`)
	// vague are words that report a failure without explaining it.
	vague = map[string]bool{"error": true, "errors": true, "exception": true, "failed": true, "failure": true, "fail": true,
		"fatal": true, "unexpected": true, "unknown": true, "internal": true, "server": true, "null": true, "none": true,
		"undefined": true, "nil": true, "occurred": true, "occured": true, "happened": true, "something": true, "went": true,
		"wrong": true, "operation": true, "request": true, "application": true, "service": true, "process": true, "system": true,
		"processing": true, "handling": true, "execution": true, "the": true, "an": true, "a": true, "has": true, "was": true,
		"is": true, "in": true, "of": true, "and": true, "with": true, "while": true, "during": true, "for": true, "to": true,
		"by": true, "at": true, "on": true, "see": true, "log": true, "logs": true, "details": true, "more": true,
		"information": true, "message": true, "please": true, "try": true, "again": true, "later": true, "unhandled": true,
		"uncaught": true, "caused": true, "omitted": true, "object": true, "redacted": true, "withheld": true, "arguments": true,
		"encoded": true, "environment": true, "value": true, "private": true, "address": true, "code": true, "status": true, "exit": true, "run": true,
		"job": true, "task": true, "main": true, "program": true, "startup": true, "initialization": true}
)

// guideSpan is how far before an address the words that announce it are
// looked for.
const guideSpan = 80

// recordBody is a text record's message without its time, level, thread and
// logger.
func recordBody(header string) string {
	body := strings.TrimSpace(header)
	for range 8 {
		loc := recordLead.FindStringIndex(body)
		if loc == nil {
			break
		}
		rest := strings.TrimSpace(body[loc[1]:])
		if strings.Trim(body[:loc[1]], digits+" \t") == "" && rest != "" && !recordLead.MatchString(rest) {
			break // "12 rows were refused": a count, not a process or thread
		}
		body = rest
	}
	if loc := loggerColon.FindStringIndex(body); loc != nil {
		body = strings.TrimSpace(body[loc[1]:])
		if m := contextLabel.FindStringIndex(body); m != nil {
			body = strings.TrimSpace(body[m[1]:])
		}
		return body
	}
	if loc := loggerWord.FindStringIndex(body); loc != nil {
		return strings.TrimSpace(body[loc[1]:])
	}
	return strings.TrimPrefix(body, ": ")
}

// dropGuidance removes the sentences that only point to help: an address
// after "visit" or "for more information" is documentation, never the
// resource that failed.
func dropGuidance(text string) string {
	if !strings.Contains(text, "://") && !strings.Contains(text, "ore info") && !strings.Contains(text, "ee ") {
		return strings.TrimSpace(text)
	}
	var b strings.Builder
	for start := 0; start < len(text); {
		end := len(text)
		if loc := sentence.FindStringIndex(text[start:]); loc != nil {
			end = start + loc[1]
		}
		part := text[start:end]
		start = end
		if !guidance.MatchString(part) {
			for at := 0; ; {
				i := strings.Index(part[at:], "://")
				if i < 0 {
					break
				}
				from := strings.LastIndexAny(part[:at+i], " \t\n('\"") + 1
				if loc := guideWord.FindStringIndex(part[max(0, from-guideSpan):from]); loc != nil {
					part = part[:max(0, from-guideSpan)+loc[0]]
					break
				}
				at += i + 3
			}
			b.WriteString(part)
		}
	}
	return strings.TrimSpace(b.String())
}

// explains reports whether a message says anything beyond that something
// failed. Repeating the exception's own name explains nothing. A name, a
// quoted value or a word of a script without spaces counts on its own.
func explains(text, exception string) bool {
	own := map[string]bool{}
	for _, w := range camelWords(simpleName(exception)) {
		own[w] = true
	}
	n := 0
	for w := range strings.FieldsFuncSeq(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '.' && r != '\''
	}) {
		w = strings.Trim(w, ".'")
		lower := strings.ToLower(w)
		wide := 0
		for _, r := range w {
			if unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Thai) {
				wide++
			}
		}
		switch {
		case wide >= 3, len(w) > 4 && strings.ContainsAny(w, "_.") && strings.ContainsFunc(w, unicode.IsLetter):
			return true
		case len(w) < 2 || vague[lower] || strings.EqualFold(w, simpleName(exception)) || !strings.ContainsFunc(w, unicode.IsLetter):
		case own[lower] && !strings.Contains(text, " "):
		default:
			if n++; n == 2 {
				return true
			}
		}
	}
	return n == 1 && (namedThing.MatchString(text) || plainHost.MatchString(text)) || statedStatus.MatchString(text)
}

// adds reports whether a wrapper's or record's message says something the
// reason itself does not.
func adds(context, message string) bool {
	if !explains(context, "") || strings.Contains(message, context) || strings.Contains(context, message) {
		return false
	}
	have, fresh := contentWords(message), 0
	for w := range contentWords(context) {
		if !have[w] {
			fresh++
		}
	}
	return fresh >= 2
}

// statesProblem reports whether an error-level record's message states what
// is wrong. The level alone does not: a report title or a registration
// notice may be logged as an error.
func statesProblem(body string) bool {
	return explains(body, "") && problem.MatchString(body)
}

// messageCode is an error code the message itself states.
func messageCode(msg string) string {
	for _, stated := range statedCode {
		if stated.needs != "" && !strings.ContainsAny(msg, stated.needs) {
			continue
		}
		if m := stated.re.FindStringSubmatch(msg); m != nil && !severityTag[m[1]] {
			if c := errorLabel(m[1]); c != "" {
				return c
			}
		}
	}
	return ""
}

// errorLabel validates a code: an error number such as ORA-01017 or 42703,
// or a name-like label.
func errorLabel(c string) string {
	if errorNumber.MatchString(c) || labelCode.MatchString(c) && SafeLabel(strings.ToLower(c)) && nameLike(c) {
		return c
	}
	return ""
}

// specificCode reports a code that identifies one failure wherever it is
// repeated: an error number with a letter prefix. Errno names and status
// numbers are shared by unrelated failures.
func specificCode(c string) bool {
	return len(c) >= 6 && errorNumber.MatchString(c) && c[0] >= 'A'
}

// failingHost is the host the message names as the peer, and the sanitized
// path of its address when it has one.
func failingHost(msg string) (host, path string) {
	msg = dropGuidance(msg)
	if host, path = reference(msg); host != "" {
		return host, path
	}
	for _, m := range plainHost.FindAllStringSubmatch(msg, 4) {
		if h := m[1] + m[2]; hostName.MatchString(h) && !codeFile.MatchString(h) && nameLike(h) || ipAddress.MatchString(h) {
			return h, ""
		}
	}
	return "", ""
}

var ipAddress = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)

// namedResource is the first resource, setting or file the sanitized reason
// names, as a bounded token.
func namedResource(text string) string {
	found := namedThing.FindAllStringSubmatchIndex(text, 6)
	// What the message quotes is what it is about; a bare name may only say
	// where.
	slices.SortStableFunc(found, func(a, b []int) int { return min(b[2], 0) - min(a[2], 0) })
	for _, m := range found {
		name := ""
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 && (m[g] == 0 || !strings.ContainsRune("/[<#", rune(text[m[g]-1]))) { // part of an address or a label
				name = strings.TrimRight(text[m[g]:m[g+1]], ".:")
			}
		}
		if len(name) < 3 || strings.Contains(name, "://") || errorNumber.MatchString(name) || strings.EqualFold(name, "nonetype") ||
			!strings.ContainsFunc(name, unicode.IsLetter) || errorLike(name) || credentialField.MatchString(name+"=") {
			continue
		}
		safe := true
		for _, part := range strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("/._:-$", r) }) {
			safe = safe && nameLike(part) && !notResource[strings.ToLower(part)]
		}
		if safe {
			return name
		}
	}
	return ""
}

// errorLike reports an errno or exception name, which names the failure and
// not a resource.
func errorLike(name string) bool {
	return codeConditions[name] != investigation.ConditionNone || strings.HasPrefix(name, "ERR_") ||
		throwableHead.MatchString(name)
}
