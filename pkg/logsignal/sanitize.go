package logsignal

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Sanitizing the application's own words before they enter a result. The
// order matters: dumps go first, so no rule has to understand them; then
// credentials, by the shared redactor; then identifiers; and only then is
// the text cut, so a cut never exposes part of a masked value. Text whose
// sensitive part has no clear extent is withheld, never guessed.

// Sanitizer replaces identifiers consistently within one request: the same
// tenant is [TENANT_ID_1] wherever that request reports it. It lives as long
// as its request and its mapping is never stored or returned.
type Sanitizer struct {
	labels map[string]string // identifier to label
	counts map[string]int
	login  func(string) bool // see Read.Login; nil recognizes none
}

// NewSanitizer returns the sanitizer of one request.
func NewSanitizer() *Sanitizer {
	return &Sanitizer{labels: map[string]string{}, counts: map[string]int{}}
}

const maxIdentifiers = 64 // distinct identifiers one request numbers

var (
	ansiCode  = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	uuidValue = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	// accountNumber is a twelve-digit cloud account, alone or in an ARN.
	accountNumber = regexp.MustCompile(`(^|[^\w.:-]|(?i:arn:[\w-]*:[\w-]*:[\w-]*:))(\d{12})\b`)
	identifierOf  = regexp.MustCompile(`(?i)(tenant|directory|realm|subscription|account|client|app(?:lication)?|principal)\W*(?:id\W*)?(?:'|"|\()?$`)

	encodedValue = regexp.MustCompile(`\S*(?:%[0-9A-Fa-f]{2}|\\u00[0-9a-fA-F]{2})\S*`)
	basicValue   = regexp.MustCompile(`(?i)\b(basic)\s+([A-Za-z0-9+/_-]{6,}={0,2})`)
	envPair      = regexp.MustCompile(`\b[A-Z][A-Z0-9_]{2,}=\S+`)
	addressRef   = regexp.MustCompile(`\b[a-z][a-z0-9+.-]{1,15}://[^\s'"<>()\[\]]+`)
	listItem     = `(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|\\"[^"\\]*\\")`
	listValue    = `\s*(?:` + listItem + `|[^\[\]()'",]+)\s*`
	// argumentList is a bracketed list with quoted values, as a failed
	// command prints its arguments and a driver its parameters. One that does
	// not close runs to the end of the text.
	argumentList = regexp.MustCompile(`\[` + listValue + `(?:,` + listValue + `)+,?\s*\]|\[\s*` + listItem + `\s*,[^\[\]()]*$`)
	// commandLine is a failed command as one string: its program is kept.
	commandLine = regexp.MustCompile(`(?i)(\bcommand(?: failed)?:?\s+(?:'[^\s'\[]+|"[^\s"\[]+|\\"[^\s"\\\[]+))\s.*(\\"|['"])|(\bcommand failed:\s+[^\s'"\[]+)\s.+$|(\bcommand(?: failed)?:?\s+['"][^\s'"\[]+)\s[^'"]*$`)
	objectPair  = regexp.MustCompile(`["']?[\w$ .-]+\\?["']?\s*[:=]`)
	quotedKey   = regexp.MustCompile(`["'][\w$ .-]+\\?["']\s*:`)
	mixedToken  = regexp.MustCompile(`[A-Za-z0-9]{12,}`)
)

const (
	omittedObject    = "[object omitted]"
	omittedArguments = "[arguments omitted]"
	omittedValue     = "[encoded value omitted]"

	omittedEnvironment = "[environment omitted]"
)

// Reason sanitizes and bounds one message Kubernetes reports to at most
// limit bytes. ok is false when it cannot be shown safely: it holds a private
// key, or what is left after withholding says nothing.
func (s *Sanitizer) Reason(message string, limit int) (text string, truncated, changed, ok bool) {
	if text, changed, ok = s.masked(message); !ok {
		return "", false, true, false
	}
	text, truncated = cutMiddle(text, limit)
	return text, truncated, changed, text != ""
}

// logged is Reason for a message an application wrote: it also passes
// release, whole, so a cut never changes what release sees.
func (s *Sanitizer) logged(message string, as standing, limit int) (text string, truncated, changed, ok bool) {
	if text, changed, ok = s.masked(message); !ok {
		return "", false, true, false
	}
	kept := s.release(text, as)
	changed = changed || kept != text
	text, truncated = cutMiddle(kept, limit)
	return text, truncated, changed, strings.Trim(strings.NewReplacer(withheldText, "", redacted, "").Replace(text), " /.,;:|-") != ""
}

// masked is a message on one line without credentials and identifiers.
func (s *Sanitizer) masked(message string) (text string, changed, ok bool) {
	if strings.Contains(message, "-----") && pemBegin.MatchString(message) {
		return "", true, false // the key may continue in any form
	}
	original := oneLine(message)
	text, _, _ = maskCredentials(original)
	text = omitDumps(statedInObjects(text))
	text = basicValue.ReplaceAllStringFunc(text, func(match string) string {
		m := basicValue.FindStringSubmatch(match)
		if strings.HasSuffix(m[2], "=") || strings.ToLower(m[2][1:]) != m[2][1:] && strings.ToUpper(m[2]) != m[2] || strings.ContainsAny(m[2], "0123456789") {
			return "credentials " + redacted
		}
		return m[1] + "\x00" + m[2] // an ordinary word: the redactor must not withhold the sentence for it
	})
	if strings.Contains(text, "://") {
		text = addressRef.ReplaceAllStringFunc(text, safeAddress)
	}
	text = replaceNeeding(`%\`, encodedValue, text, omittedValue)
	text = s.Identifiers(text) // whole, before a rule for opaque values takes part of one
	text, withheld := RedactCredentials(text)
	text = strings.ReplaceAll(text, "\x00", " ")
	text = mixedToken.ReplaceAllStringFunc(text, func(t string) string {
		if digits, _, switches, humps := shape(t); digits >= 3 && switches >= 5 || digits > 0 && humps >= 4 {
			return redacted
		}
		return t
	})
	if exposed(text) || !strings.Contains(text, " ") && strongSecret(text) || len(withheld) > 0 && !explains(text, "") {
		return "", true, false
	}
	return text, text != original, text != ""
}

// Identifiers replaces tenant, subscription, client, account and other
// machine identifiers with numbered labels.
func (s *Sanitizer) Identifiers(text string) string {
	if !strings.ContainsAny(text, digits) && !strings.Contains(text, "-") {
		return text // neither form of identifier
	}
	text = replaceIndexed(uuidValue, text, func(m []int) (int, int, string) {
		kind := "ID"
		if w := identifierOf.FindStringSubmatch(text[max(0, m[0]-40):m[0]]); w != nil {
			switch strings.ToLower(w[1]) {
			case "tenant", "directory", "realm":
				kind = "TENANT_ID"
			case "subscription":
				kind = "SUBSCRIPTION_ID"
			case "account":
				kind = "ACCOUNT_ID"
			default:
				kind = "CLIENT_ID"
			}
		}
		return m[0], m[1], s.label(kind, strings.ToLower(text[m[0]:m[1]]))
	})
	return replaceIndexed(accountNumber, text, func(m []int) (int, int, string) {
		return m[4], m[5], s.label("ACCOUNT_ID", text[m[4]:m[5]])
	})
}

func (s *Sanitizer) label(kind, value string) string {
	if l, ok := s.labels[value]; ok {
		return l
	}
	if len(s.labels) >= maxIdentifiers {
		return "[" + kind + "]"
	}
	s.counts[kind]++
	l := "[" + kind + "_" + strconv.Itoa(s.counts[kind]) + "]"
	s.labels[value] = l
	return l
}

// replaceIndexed replaces, for each match, the span replace returns.
func replaceIndexed(re *regexp.Regexp, text string, replace func(match []int) (from, to int, with string)) string {
	matches := re.FindAllStringSubmatchIndex(text, -1)
	if matches == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, m := range matches {
		from, to, with := replace(m)
		b.WriteString(text[last:from])
		b.WriteString(with)
		last = to
	}
	b.WriteString(text[last:])
	return b.String()
}

// exposed re-examines sanitized text for the forms whose exposure would be
// worst; a hit means a rule did not cover the message's layout.
func exposed(text string) bool {
	return tokenShapes.MatchString(text) || strings.Contains(text, "-") && (pemBegin.MatchString(text) || uuidValue.MatchString(text)) ||
		strings.Contains(text, "://") && urlUserinfo.MatchString(strings.ReplaceAll(text, redacted+"@", ""))
}

// oneLine joins a message into one line of printable, valid UTF-8. Control
// characters, terminal colours and characters that reorder or hide text are
// dropped.
func oneLine(s string) string {
	s = replaceNeeding("\x1b", ansiCode, strings.ToValidUTF8(s, "\uFFFD"), "")
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), !unicode.IsPrint(r) && r != utf8.RuneError:
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// omitDumps replaces what a runtime prints about its own state rather than
// what went wrong: objects, argument lists, command lines and environments.
func omitDumps(text string) string {
	text = omitObjects(text)
	if strings.Contains(text, "[") && strings.ContainsAny(text, "'\"") {
		text = argumentList.ReplaceAllStringFunc(text, func(list string) string {
			if !strings.ContainsAny(list, "'\"") {
				return list
			}
			return omittedArguments
		})
	}
	if strings.Contains(text, "ommand") {
		text = commandLine.ReplaceAllString(text, "${1}${3}${4} "+omittedArguments+"${2}")
	}
	if strings.Contains(text, "=") {
		if pairs := envPair.FindAllStringIndex(text, 3); len(pairs) == 3 {
			text = text[:pairs[0][0]] + omittedEnvironment // a value may hold spaces
		}
	}
	return text
}

// omitObjects replaces object and property dumps: a braced value with a
// quoted key or with several properties. A single plain property, as in
// "dup key: { sku: 7 }", is part of the sentence. A dump that never closes
// has no known extent, so the text ends there.
func omitObjects(text string) string {
	if !strings.Contains(text, "{") {
		return text
	}
	var b strings.Builder
	for {
		open := strings.IndexByte(text, '{')
		if open < 0 {
			b.WriteString(text)
			return b.String()
		}
		b.WriteString(text[:open])
		depth, end := 0, -1
		for i := open; i < len(text); i++ {
			if text[i] == '{' {
				depth++
			} else if text[i] == '}' {
				if depth--; depth == 0 {
					end = i + 1
					break
				}
			}
		}
		body := text[open:]
		if end >= 0 {
			body = text[open:end]
		}
		dump := quotedKey.MatchString(body) || strings.Count(body, "{") > 1 || len(objectPair.FindAllStringIndex(body, 2)) == 2 ||
			strings.Contains(body, "[") && objectPair.MatchString(body)
		switch {
		case dump:
			b.WriteString(omittedObject)
		default:
			b.WriteString(body)
		}
		if end < 0 {
			return b.String()
		}
		text = text[end:]
	}
}

// safeAddress keeps an address's scheme, host and name-like path segments.
func safeAddress(raw string) string {
	address := strings.TrimRight(raw, ".,;:!?")
	tail := raw[len(address):]
	scheme, rest, _ := strings.Cut(address, "://")
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	host, path := reference(scheme + "://" + rest)
	if host == "" {
		return "[address omitted]" + tail
	}
	return scheme + "://" + host + path + tail
}

// cutMiddle bounds text to limit bytes. A long chain says what was attempted
// at its start and why it failed at its end, so the middle is cut, at spaces
// where there are any and never inside a character.
func cutMiddle(text string, limit int) (string, bool) {
	if len(text) <= limit {
		return text, false
	}
	const mark = " … "
	head := (limit - len(mark)) * 3 / 5
	tail := len(text) - (limit - len(mark) - head)
	for head > 0 && !utf8.RuneStart(text[head]) {
		head--
	}
	for tail < len(text) && !utf8.RuneStart(text[tail]) {
		tail++
	}
	if i := strings.LastIndexByte(text[:head], ' '); i > head/2 {
		head = i
	}
	if i := strings.IndexByte(text[tail:], ' '); i >= 0 && i < (len(text)-tail)/2 {
		tail += i + 1
	}
	return strings.TrimSpace(text[:head]) + mark + strings.TrimSpace(text[tail:]), true
}

// reportedReason builds the reason of one failure from its message and the
// message of the wrapper or record that reported it.
func (s *Sanitizer) reportedReason(message, context, exception string, as standing) investigation.ReportedReason {
	message = dropGuidance(message)
	if !explains(message, exception) {
		if context = dropGuidance(context); !explains(context, exception) {
			if masked := message + context; strings.Contains(masked, redacted) || strings.Contains(masked, withheldText) {
				return investigation.ReportedReason{State: investigation.ReasonWithheld}
			}
			return investigation.ReportedReason{State: investigation.ReasonAbsent}
		}
		message, context = context, ""
	}
	text, truncated, changed, ok := s.logged(message, as, investigation.MaxReason)
	if !ok || !explains(text, exception) {
		return investigation.ReportedReason{State: investigation.ReasonWithheld}
	}
	r := investigation.ReportedReason{State: investigation.ReasonStated, Text: text, Truncated: truncated, Redacted: changed}
	if context = dropGuidance(context); adds(context, message) {
		if c, _, _, ok := s.logged(context, as, investigation.MaxReasonContext); ok && !strings.Contains(text, c) {
			r.Context = c
		}
	}
	return r
}

var (
	// objectWords is a property of a printed object that holds its words,
	// quoted; a quote inside the value ends it only before the next property
	// or the end of the object.
	objectWords = regexp.MustCompile(`["']?\b(?:message|msg|error|reason|problem|description|detail|details|title|cause)["']?\s*[:=]\s*(?:"((?:[^"\\]|\\.)+)"|'(.+?)'\s*(?:[,}\]]|$))`)
	// objectKey is the setting or field the object is about.
	objectKey = regexp.MustCompile(`["']?\b(?:key|field|path|property|parameter|setting)["']?\s*[:=]\s*["']([A-Za-z][\w.\[\]-]{1,60})["']`)
)

// statedInObjects replaces a printed error object by the sentence it holds:
// "TomlError { message: "expected f64", key: "step" }" says why the program
// failed, where the rest of the object is a dump. An object without such a
// sentence is left for omitObjects. The text is already masked.
func statedInObjects(text string) string {
	open := strings.IndexByte(text, '{')
	if open < 0 {
		return text
	}
	end := strings.LastIndexByte(text, '}')
	if end < open {
		return text
	}
	body := text[open : end+1]
	m := objectWords.FindStringSubmatch(body)
	if m == nil || !sentenceLike(m[1]+m[2]) || strings.ContainsAny(m[1]+m[2], "{}") {
		return text
	}
	said := strings.ReplaceAll(m[1]+m[2], `\"`, `"`)
	if key := objectKey.FindStringSubmatch(body); key != nil && !strings.Contains(said, key[1]) && !credentialField.MatchString(key[1]+"=") {
		said += " (" + key[1] + ")"
	}
	before := strings.TrimRight(text[:open], "[ ")
	if before != "" && !strings.HasSuffix(before, ":") {
		before += ":"
	}
	return strings.TrimSpace(before + " " + said + strings.TrimLeft(text[end+1:], "] "))
}
