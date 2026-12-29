package logsignal

import (
	"regexp"
	"strings"
	"unicode"
)

// Where a recognized credential ends. Once a label, option or phrase says
// that a credential follows, its value is masked to an end the text itself
// establishes: a closing quote, the bracket that encloses the field, or the
// marker of the next exception. A word break, a comma or the next
// "name=" establishes nothing, since a password may hold any of them, so
// everything after such a value is withheld. No rule here judges whether the
// words that follow look like a value or like a sentence.

// maxValues bounds the values of one kind that are told apart in one line;
// a line with more is a dump, and its rest is withheld. Finding the end of a
// value looks at the whole line, so without a bound a hostile line would
// cost the square of its length.
const maxValues = 32

const withheldText = "[WITHHELD]"

const passwordWord = `(?:pass(?:word|wd|phrase|code)|pwd)`

// credentialLabel matches text up to where a credential's value starts.
type credentialLabel struct {
	needs []string // lower-case; the pattern matches nothing without one of them
	re    *regexp.Regexp
	holds func(before, rest string) bool // whether rest, after the text before it, starts with a value; nil when it always does
}

// credentialField is a field name that holds a credential word, and its
// separator. A user, a note in brackets or a word such as "is" may stand
// between them. Full-width separators are written in Chinese and Japanese
// text.
var credentialField = regexp.MustCompile(`(?i)(?:pass(?:word|wd|[ _-]phrase)?|pwd|\bpw|secret|token|` +
	`(?:api|access|private|account|secret|shared|signing|encryption|master)[ _-]?key|credential|cookie2?|sharedaccesssignature)[\w.\[\]-]*` +
	`(?:(?:\s+(?:for|of)\s+(?:user\s+|role\s+|account\s+)?\S+|\s+(?:is|was)|\s*\([^()]*\))??` +
	`\\*["']?\s*(?:=>|->|→|[=:：＝])|\s+\w+\s*=|["']\s*,)\s*`)

var credentialLabels = []credentialLabel{
	{[]string{"authorization"}, regexp.MustCompile(`(?i)authorization[\\"']*\s*(?:=>|[=:：＝])\s*(?:(?:bearer|digest|token)\s+)?`), nil},
	{[]string{"pass", "pw", "secret", "token", "key", "credential", "cookie", "sharedaccesssignature"},
		credentialField, fieldValue},
	// Command-line credentials: a long option named after one and the short
	// options clients take a password or user:password with.
	{[]string{"pass", "pwd", "secret", "token", "key", "credential", "auth"},
		regexp.MustCompile(`(?i)(?:^|[\s"'\[(,])--?[\w-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api-?key|access-?key|credentials?|auth)\b["']?(?:\s*,)?[\s=]+`), nil},
	{[]string{"-u", "user"}, regexp.MustCompile(`(?i)(?:^|[\s"'\[(])(?:-u|--(?:proxy-)?user)["']?(?:\s*,)?[\s=]+["']?[^\s:"']+:`), nil},
	{[]string{"-p"}, regexp.MustCompile(`(?:^|[\s"'\[(])-p(?:["']?(?:\s*,)?\s+)?`), shortOptionValue},
	{[]string{"-a", "-w"}, regexp.MustCompile(`(?:^|[\s"'\[(])-[aAwW]["']?(?:\s*,)?\s+`), secretWord},
	// A value a sentence names. Text after "password is", or in quotes or
	// brackets after "password", is a value whatever its shape; elsewhere the first word must
	// be shaped like one, or the sentence simply goes on.
	{[]string{"pass", "pwd"}, regexp.MustCompile(`(?i)\b` + passwordWord + `(?:\s+(?:is|was)\s+|\s*\()`), nil},
	{[]string{"pass", "pwd"}, regexp.MustCompile(`(?i)\b` + passwordWord + `\s+(?:of |value )?`), func(_, rest string) bool {
		return strings.IndexAny(rest, "\"'`") == 0 || strings.HasPrefix(rest, "“") || strings.HasPrefix(rest, "‘")
	}},
	{[]string{"pass", "pwd", "secret", "token", "key", "credential"},
		regexp.MustCompile(`(?i)\b(?:` + passwordWord + `|secret|token|(?:api|access)[ _-]?key|credential)\s+(?:is |was |of |value )?`), secretWord},
	{[]string{"cookie"}, regexp.MustCompile(`(?i)\bcookie\s+[\w.-]+=`), nil},
}

// typeLabel is an exception type with a credential word in its name. What
// follows its colon is the exception's message.
var typeLabel = regexp.MustCompile(`(?:Exception|Error|Failure|Fault):\s*$`)

// passwordUsed is a server's statement of whether a login came with one.
var passwordUsed = regexp.MustCompile(`^(?:YES|NO)\)`)

// fieldValue reports a field's value, as opposed to the message of an
// exception, or the port of a host or the line of a source file with such a
// name.
func fieldValue(before, rest string) bool {
	if passwordUsed.MatchString(rest) && strings.HasSuffix(before, "(using password: ") {
		return false
	}
	if portOrPath.MatchString(rest) {
		name := strings.TrimSuffix(before, ":")
		word := name[strings.LastIndexAny(name, " \t\"'(")+1:]
		if _, host, ok := strings.Cut(word, "://"); codeFile.MatchString(name) || ok && hostName.MatchString(host) {
			return false
		}
	}
	if strings.HasSuffix(strings.TrimSpace(before), ",") {
		return isQuote(rest) // a name and its value as two quoted items
	}
	return !typeLabel.MatchString(before)
}

// secretWord reports that rest starts with a word shaped like a secret.
func secretWord(_, rest string) bool {
	word := strings.TrimLeft(rest, "\"'")
	if end := strings.IndexAny(word, " \t\"',;()[]"); end >= 0 {
		word = word[:end]
	}
	if loc := tokenShapes.FindStringIndex(word); loc != nil && loc[1]-loc[0] == len(word) {
		return false // its format says where it ends: tokenShapes masks it
	}
	return len(word) >= 6 && proseValue(word, false)
}

// shortOptionValue reports a value of -p, as opposed to an option whose name
// merely begins with p.
func shortOptionValue(_, rest string) bool { return len(rest) >= 3 && !optionWord.MatchString(rest) }

// nextException is the only prose that ends an unquoted value: the marker
// and type with which a runtime starts the next exception of a chain.
var nextException = regexp.MustCompile(`;?\s*nested exception is\s+[\w.$]+(?:Exception|Error|Failure|Fault)\b`)

// maskCredentials masks every credential text labels, and user information
// in addresses. withheld reports that text after a value was dropped with
// it; open that the last value may continue on the next line.
func maskCredentials(text string) (masked string, withheld, open bool) {
	head := loggerEnd(text) // a logger's name may hold a credential word
	logger := text[:head]
	text, withheld = maskUserInformation(text[head:])
	open = withheld || cutAddress.MatchString(text)
	text = replaceSpans(text, commandCredentials(text), func(mask string) string { return mask })
	if strings.Contains(text, "-") && strings.ContainsAny(text, "[(") {
		// An option and its value may be items of one list, which ends where
		// its bracket closes.
		text = argumentList.ReplaceAllStringFunc(text, func(list string) string {
			if strings.Contains(list, "'-") || strings.Contains(list, `"-`) {
				open = open || !strings.HasSuffix(list, "]")
				return omittedArguments
			}
			return list
		})
	}
	lower := strings.ToLower(text)
	for _, l := range credentialLabels {
		if !containsAny(lower, l.needs...) {
			continue
		}
		var w, o bool
		text, w, o = l.mask(text)
		withheld, open = withheld || w, open || o
	}
	if !containsAny(lower, secretStems...) {
		return logger + text, withheld, open
	}
	text, w, o := maskSentence(text) // after the labels, which say more surely where a value ends
	return logger + text, withheld || w, open || o
}

// classLogger is a qualified class name in the logger's place of a record.
var classLogger = regexp.MustCompile(`^[a-z][\w$]*(?:\.[\w$]+)*\.[A-Z][\w$]*(?:\s*\[[^\]]*\])?\s+[:-]\s+`)

// loggerEnd is where the message of a record starts whose time, level or
// thread is followed by a class name as its logger, else 0.
func loggerEnd(text string) int {
	at := len(text) - len(strings.TrimLeft(text, " \t"))
	lead := at
	for range 8 {
		loc := recordLead.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		at += loc[1]
	}
	if loc := classLogger.FindStringIndex(text[at:]); loc != nil && at > lead {
		return at + loc[1]
	}
	return 0
}

func (l credentialLabel) mask(text string) (masked string, withheld, open bool) {
	var out strings.Builder
	at := 0
	for values := 0; ; {
		loc := l.re.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		start := at + loc[1]
		rest := text[start:]
		out.WriteString(text[at:start])
		at = start
		if l.holds != nil && !l.holds(text[:start], rest) || inAddressQuery(text[:start]) {
			continue
		}
		if values++; values > maxValues {
			out.WriteString(withheldText)
			return out.String(), true, true
		}
		n, closed := valueExtent(text[:start], rest)
		value := rest[:n]
		switch {
		case n == 0:
			open = true // a label at the end of the line
		case value == redacted:
			out.WriteString(redacted)
		case strings.HasPrefix(value, withheldText):
			out.WriteString(withheldText)
			withheld, open = true, true
		case closed && isQuote(value):
			mark := value[:strings.IndexAny(value, "\"'`")+1]
			out.WriteString(mark + redacted + mark)
		case closed || !strings.ContainsAny(value, " \t"):
			out.WriteString(redacted)
			open = open || !closed
		default:
			out.WriteString(withheldText)
			withheld, open = true, true
		}
		at += n
	}
	if at == 0 {
		return text, false, false
	}
	out.WriteString(text[at:])
	return out.String(), withheld, open
}

func isQuote(value string) bool {
	mark := strings.TrimLeft(value, `\`)
	return mark != "" && strings.IndexAny(mark, "\"'`") == 0
}

// inAddressQuery reports a parameter of an address's query other than a
// password. Such a value is encoded, so it ends with the parameter;
// signedParam masks it.
func inAddressQuery(label string) bool {
	i := strings.LastIndexAny(label, "?&#")
	if i < 0 || strings.ContainsAny(label[i:], " \t\"'") || strings.Contains(strings.ToLower(label[i:]), "pass") || strings.Contains(strings.ToLower(label[i:]), "pwd") {
		return false
	}
	return strings.Contains(label[strings.LastIndexAny(label[:i], " \t\"'")+1:i], "://")
}

// valueExtent returns how much of rest belongs to the value that starts it.
// closed is true when the text establishes the end; otherwise the value is
// everything up to the next exception or the end of the text.
func valueExtent(before, rest string) (n int, closed bool) {
	if strings.HasPrefix(rest, redacted) {
		return len(redacted), true // masked by an earlier rule, or by the application
	}
	if rest == "" {
		return 0, false
	}
	switch {
	case isQuote(rest):
		n = quoteEnd(rest)
	case !strings.ContainsRune("[{(<", rune(rest[0])):
		n = enclosingEnd(before, rest)
	}
	if n > 0 {
		return n, true
	}
	if loc := nextException.FindStringIndex(rest); loc != nil {
		return loc[0], false
	}
	return len(rest), false
}

// quoteEnd is the length of the quoted value that starts text, quotes
// included, or 0 when its end is not certain: the quote does not close,
// something other than a delimiter follows it, or another quote of its kind
// is left over. Inside another string the quotes are escaped, and the value
// ends at a quote escaped as often as its first.
func quoteEnd(text string) int {
	level := len(text) - len(strings.TrimLeft(text, `\`))
	mark := text[level]
	end, slashes := 0, 0
	for i := level + 1; i < len(text) && end == 0; i++ {
		switch {
		case text[i] == '\\':
			slashes++
			continue
		case text[i] == mark && (slashes == level || level == 0 && slashes%2 == 0):
			end = i + 1
		case text[i] == mark && slashes < level:
			return 0 // the enclosing string ends first
		}
		slashes = 0
	}
	if end == 0 {
		return 0
	}
	after := text[end:]
	if after != "" && (after[0] == mark || !strings.ContainsRune(" \t,;:.!?)]}>&|/'\"`", rune(after[0]))) {
		return 0
	}
	if level > 0 {
		return end
	}
	if next := strings.TrimLeft(after, " \t"); next != "" && strings.IndexByte("+\"'", next[0]) >= 0 && next != after {
		return 0 // the value goes on in another string
	}
	left := 0
	for i := range len(after) {
		letters := i > 0 && isAlnum(after[i-1]) && i+1 < len(after) && isAlnum(after[i+1]) // an apostrophe
		if after[i] == mark && !letters && (i == 0 || after[i-1] != '\\') {
			left++
		}
	}
	if left%2 != 0 {
		return 0
	}
	return end
}

var closing = map[byte]byte{'(': ')', '[': ']', '{': '}'}

// enclosingEnd is where the bracket that encloses a field closes in rest, or
// 0 when no bracket encloses it or a closing bracket is left over, which
// means that the value itself holds one.
func enclosingEnd(before, rest string) int {
	var stack []byte
	for i := range len(before) {
		switch c := before[i]; c {
		case '(', '[', '{':
			stack = append(stack, c)
		case ')', ']', '}':
			if len(stack) > 0 && closing[stack[len(stack)-1]] == c {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if len(stack) == 0 {
		return 0
	}
	opened := stack[len(stack)-1]
	end, depth := 0, 0
	for i := range len(rest) {
		switch rest[i] {
		case opened:
			depth++
		case closing[opened]:
			switch {
			case depth > 0:
				depth--
			case end == 0:
				end = i
			case strings.Count(string(stack), string(opened)) < 2:
				return 0
			}
		}
	}
	return end
}

var (
	addressHead  = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://`)
	addressStart = regexp.MustCompile(`^` + addressHead.String())
	// cutAddress is an address that ends in its user information.
	cutAddress = withWords(`[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@"'<>]+:(?:[^\s"'<>@/\d][^\s"'<>@/]*)?$`, "://")
	portOrPath = regexp.MustCompile(`^\d{1,5}(?:$|[^\w@!#$%^&*+=~-])`)
)

// maskUserInformation masks user information in addresses. A password may
// itself hold a slash, a hash or an at sign, so it reaches to the last at
// sign of the address; when it holds a space no end is certain.
func maskUserInformation(text string) (string, bool) {
	if !strings.Contains(text, "://") || !strings.Contains(text, "@") {
		return text, false
	}
	var out strings.Builder
	for {
		loc := addressHead.FindStringIndex(text)
		if loc == nil {
			break
		}
		out.WriteString(text[:loc[1]])
		text = text[loc[1]:]
		word, tail := text, ""
		if i := strings.IndexAny(text, " \t\"'<>"); i >= 0 {
			word, tail = text[:i], text[i:]
		}
		user := strings.IndexAny(word, "/:@?#")
		if user < 0 {
			continue
		}
		at := -1
		switch word[user] {
		case '@':
			at = user
		case ':':
			if at = strings.LastIndexByte(word, '@'); at < 0 && portOrPath.MatchString(word[user+1:]) {
				continue
			}
		default:
			continue
		}
		if next := addressHead.FindStringIndex(tail); next != nil {
			tail = tail[:next[0]]
		}
		if word[user] == ':' && user+1 < len(word) && strings.Contains(tail, "@") {
			out.WriteString(withheldText)
			return out.String(), true
		}
		if at >= 0 {
			out.WriteString(redacted)
			text = text[at:]
		}
	}
	out.WriteString(text)
	return out.String(), false
}

// maskReport masks the credentials of one report's lines before anything is
// read from them, so that no parser can split a value from its label. A
// value without a certain end takes the plain lines after it too, up to the
// next line the runtime itself starts.
func maskReport(lines []string) []string {
	out := make([]string, len(lines))
	open, source := false, false
	for i, line := range lines {
		line = plain(line)
		t := strings.TrimSpace(line)
		if t == "" {
			out[i] = line
			continue
		}
		if open && !runtimeLine(t) {
			out[i] = line[:len(line)-len(strings.TrimLeft(line, " \t"))] + withheldText
			continue
		}
		out[i], _, open = maskCredentials(line)
		if source {
			open = false // a traceback's source line ends with its line
		}
		source = pythonFrame.MatchString(t)
	}
	return out
}

// runtimeLine reports a line that a runtime prints around messages.
func runtimeLine(t string) bool {
	return frameStart.MatchString(t) || chainMarker.MatchString(t) || pythonMarker.MatchString(t) || pythonFrame.MatchString(t) ||
		runtimeStart(t) || goroutine.MatchString(t) || throwableHead.MatchString(t)
}

// maskMessage masks a field of a structured record, which may hold a whole
// report.
func maskMessage(text string) string {
	if !strings.Contains(text, "\n") {
		text, _, _ = maskCredentials(plain(text))
		return text
	}
	return strings.Join(maskReport(strings.Split(text, "\n")), "\n")
}

// plain drops what could hide a label from the patterns that look for it:
// terminal colours, and control characters and invisible ones inside a word.
func plain(line string) string {
	hidden := func(r rune) bool {
		return r != '\t' && (unicode.IsControl(r) || r > unicode.MaxASCII && !unicode.IsPrint(r))
	}
	if !strings.ContainsFunc(line, hidden) {
		return line
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r > unicode.MaxASCII && unicode.IsSpace(r):
			return ' '
		case r != unicode.ReplacementChar && hidden(r):
			return -1
		}
		return r
	}, ansiCode.ReplaceAllString(line, ""))
}
