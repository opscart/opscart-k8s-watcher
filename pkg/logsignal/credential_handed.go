package logsignal

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// A credential made of ordinary words looks like the text of a failure.
// HandedCredentials finds the values that a log explicitly labels in layouts
// that one line's rules do not see whole: on the line after the label, as the
// value of a name and value pair, after a label in another language, and of
// several words. Nothing is found without a label.

const (
	labelWord  = `(?:password|passwd|pwd|passphrase|passcode|secret|token|credentials?|(?:api|access|private|signing|encryption|auth)[ _.-]?key)`
	labelMark  = `["'\\)\]]*\s*(?:=>|[=:：＝])`
	maxAhead   = 2   // lines between a label and its value
	maxHandled = 200 // characters of a value
	maxPrefix  = 8   // words of a value whose end is unclear
)

var (
	labelName = regexp.MustCompile(`(?i)(?:` + labelWord + `|\b(?:pin|otp)\b|\b(?:` + foreignCredential + `)\b|` + scriptCredential + `)`)
	// aboutLabel ends a name for something about a credential, not for one.
	aboutLabel = regexp.MustCompile(`(?i)(?:name|ttl|length|policy|expiry|expires|expiration|file|path|dir|url|uri|endpoint|issuer|audience|type|count|timeout|enabled|mode|version|algorithm|rotation|provider|store|manager|class)s?$`)
	// labelAtEnd is a label that ends its line and leaves its value to the next
	// one, also as a YAML block.
	labelAtEnd = regexp.MustCompile(`(?i)(?:` + labelName.String() + `)[\pL\pN_.-]*` + labelMark + `\s*(?:[|>][+-]?)?$`)
	fieldStart = regexp.MustCompile(`^(?:- )?["']?[\w.-]+["']?\s*[:=](?:\s|$)|^[\[{}\]]`)
	// pairPart is the name or the value of a pair, or the start of an object
	// or list that a credential's label holds.
	pairPart   = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_.])(?:(name|key|field|variable|env)["'\\]*\s*[:=]\s*["'\\]*([\pL][\pL\pN_.-]*)|(value|val)["'\\]*\s*[:=]|([\pL\pN_.-]*` + labelWord + `[\pL\pN_.-]*)["'\\]*\s*[:=]\s*[\[{])`)
	quotedItem = regexp.MustCompile(`\\*"((?:[^"\\]|\\[^"])+)`)
	nameBefore = regexp.MustCompile(`([\pL][\pL\pN_.-]*)["',\s]*$`)
	// foreignLabel and the mark, verb or quote after which its value stands;
	// foreignSpoken is a sentence that hands one over. \b knows no letter
	// outside ASCII.
	foreignLabel  = regexp.MustCompile(`(?i)(?:(?:^|[^\pL\pN])(?:` + foreignCredential + `)|` + scriptCredential + `)[\pL\pN_.-]*?(?: (?:de|del|da|do|di|der|des|von|för|für|van) \pL+)?(?:` + labelMark + `|\s+(?:es|est|ist|è|é|is|was)\s|\s*は|\s+["'\x60«“„「])`)
	foreignSpoken = regexp.MustCompile(`(?i)(?:^|\s)(?:con|mit|avec|com|met|med|с)\s+(?:(?:la|el|le|a|o|dem|der|het|de)\s+)?(?:` + foreignCredential + `|парол\pL*)\s+`)
	spacedLabel   = regexp.MustCompile(`(?i)(?:password|passwd|pwd|passphrase|passcode)(?:` + labelMark + `|\s+(?:is|was)\s)`)
	unquotedEnd   = regexp.MustCompile(`["'\x60,;|}\])]|\s[\w.-]+["']?[=:]|[«»“”„「」]|[.!?。](?:\s|$)|です|\\n`)
	printedTime   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z `)
)

// namesValue reports a name whose value is a credential, as DB_PASSWORD is
// and TOKEN_TTL is not.
func namesValue(name string) bool {
	return labelName.MatchString(name) && !aboutLabel.MatchString(name)
}

// handed collects the values a log labels.
type handed struct{ found []Credential }

// take reads the value at the start of rest and reports whether one stands
// there. A quoted value is complete. An unquoted one may go over into a
// sentence, so its beginnings of two words and more count as well, and in a
// sentence the first word, as in CredentialValues.
func (h *handed) take(rest string, sentence bool) bool {
	rest = strings.TrimSpace(rest)
	if first, size := utf8.DecodeRuneInString(rest); strings.ContainsRune("«“„「", first) {
		value, _, _ := strings.Cut(rest[size:], map[rune]string{'«': "»", '“': "”", '„': "“", '「': "」"}[first])
		h.add(value)
		return true
	}
	open := strings.TrimLeft(rest, `\`)
	if open == "" {
		return false
	}
	if q := open[0]; q == '"' || q == '\'' || q == '`' {
		mark := rest[:len(rest)-len(open)+1] // as often escaped as it opened
		value := rest[len(mark):]
		for from := 0; ; {
			end := strings.Index(value[from:], mark)
			if end < 0 {
				break
			}
			if end += from; end == 0 || value[end-1] != '\\' {
				value = value[:end]
				break
			}
			from = end + 1 // a quote inside the value
		}
		h.add(value)
		if plainer := strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\/`, `/`).Replace(value); plainer != value {
			h.add(plainer)
		}
		return true
	}
	if at := unquotedEnd.FindStringIndex(open); at != nil {
		open = open[:at[0]]
	}
	words := strings.Fields(open)
	h.add(strings.Join(words, " "))
	for n := 2; n < min(len(words), maxPrefix); n++ {
		h.add(strings.Join(words[:n], " "))
	}
	if len(words) > 1 && (!plainWord(words[0]) || sentence && len(words[0]) > 3 && !goesOnAbout(words[0])) {
		h.add(words[0])
	}
	return len(words) > 0
}

func (h *handed) add(value string) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxHandled || strings.ContainsAny(value[:1], "<[${%(*") || noCredential.MatchString(value) || filesystem.MatchString(value) {
		return
	}
	weak := len(value) < 3 || shortNumber.MatchString(value) || afterCredential.MatchString(value)
	h.found = append(h.found, Credential{value, weak})
}

// HandedCredentials are those values, each as a whole.
func HandedCredentials(log string) []Credential {
	var h handed
	awaited := false        // the next line holds a value
	owner, ownerAt := "", 0 // the last name of a pair without a value
	stray, strayAt := "", 0 // the last value of a pair without a name
	strayField := false     // it stands where a field does
	at := 0
	for line := range strings.SplitSeq(log, "\n") {
		line = printedTime.ReplaceAllString(plain(line), "")
		if strings.TrimSpace(line) == "" {
			continue
		}
		at++
		if awaited {
			if value := recordBody(line); !marksFailure(line) && !fieldStart.MatchString(value) {
				h.take(value, false)
			}
			awaited = false
		}
		if at-ownerAt > maxAhead {
			owner = ""
		}
		if at-strayAt > maxAhead || strings.HasPrefix(strings.TrimSpace(line), "- ") {
			stray = ""
		}
		labelled := mayLabel(line)
		if !labelled && owner == "" && !containsAny(strings.ToLower(line), "val", "name", "key", "field", "variable", "env") {
			continue
		}
		for _, m := range pairPart.FindAllStringSubmatchIndex(line, maxValues) {
			rest := line[m[1]:]
			switch {
			case m[4] >= 0: // a name
				name := line[m[4]:m[5]]
				if stray != "" && (strayField || strayAt == at) {
					if namesValue(name) {
						h.take(stray, false)
					}
					stray, owner = "", ""
					continue
				}
				owner, ownerAt, stray = name, at, ""
			case m[6] >= 0: // a value
				if owner == "" {
					if b := nameBefore.FindStringSubmatch(line[:m[6]]); b != nil && namesValue(b[1]) {
						owner = b[1]
					}
				}
				switch value := strings.TrimSpace(rest); {
				case owner == "":
					stray, strayAt = value, at
					before := strings.TrimRight(line[:m[6]], ` "'\`)
					strayField = before == "" || strings.ContainsAny(before[len(before)-1:], "-{,[(")
				case !namesValue(owner):
				case value == "" || value[0] == '|' || value[0] == '>':
					awaited = true
				default:
					h.take(value, false)
				}
				owner = ""
			case namesValue(line[m[8]:m[9]]): // an object or a list
				owner, ownerAt = line[m[8]:m[9]], at
				if line[m[1]-1] == '[' {
					list, _, _ := strings.Cut(rest, "]")
					for _, item := range quotedItem.FindAllStringSubmatch(list, maxValues) {
						h.add(item[1])
					}
				}
			}
		}
		if !labelled {
			continue
		}
		body := recordBody(line)
		if labelAtEnd.MatchString(body) {
			awaited = !statesClosing(strings.TrimRight(body, " :=|>+-"))
		} else if name := strings.Trim(body, `"'- `); !strings.ContainsAny(name, " \t:=") && namesValue(name) {
			awaited = true // the line is a label and nothing else
		}
		for _, l := range foreignLabel.FindAllStringIndex(line, maxValues) {
			rest := line[l[1]:]
			if q, size := utf8.DecodeLastRuneInString(line[:l[1]]); strings.ContainsRune("\"'`«“„「", q) {
				rest = line[l[1]-size:]
			}
			h.take(rest, true)
		}
		for _, l := range foreignSpoken.FindAllStringIndex(line, maxValues) {
			h.take(line[l[1]:], true)
		}
		h.spaced(line)
	}
	return h.found
}

// spaced takes the further words of a value of which CredentialValues, by its
// rules for sentences, takes the first.
func (h *handed) spaced(line string) {
	for _, l := range spacedLabel.FindAllStringIndex(line, maxValues) {
		rest := line[l[1]:]
		if at := unquotedEnd.FindStringIndex(rest); at != nil {
			rest = rest[:at[0]]
		}
		words := strings.Fields(rest)
		if len(words) < 2 {
			continue
		}
		for _, c := range CredentialValues(line[l[0]:]) {
			if c.Value == words[0] {
				h.take(rest, false)
				break
			}
		}
	}
}
