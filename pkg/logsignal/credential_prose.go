package logsignal

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Credentials a sentence hands over without a label: "the key I was given,
// X, does not open it", "tried X as the password". What marks such a value is
// its place beside a word for a credential, not its own look, so three
// positions are masked whatever stands there, and any word of the line that
// is shaped like a generated secret is masked wherever it stands. A position
// whose end the sentence does not show takes the rest of the line with it.
//
// A chosen password that is an ordinary word, unquoted and in none of these
// positions, reads like the sentence around it and is not recognized.

const (
	secretNoun = `(?:pass[ _-]?(?:words?|wd|phrases?|codes?)|pwd|creds?|credentials?|secrets?|tokens?|pin|otp|keys?|(?:login|security|access|activation) codes?|cookies?)`
	// foreignCredential and scriptCredential are words for a credential in
	// other languages, the latter in scripts that \b does not know.
	foreignCredential = `contrase[nñ]as?|claves?|secretos?|senhas?|segredos?|mots? de passe|identifiants?|jetons?|passw[oö]rte?r?|kennw[oö]rte?r?|schl[uü]ssel|geheimniss?e?|geheim\w*|parol[ae]|chiav[ei]|segret[oi]|wachtwoord(?:en)?|sleutels?|has[lł][oa]|klucz\w*|l[oö]senord|adgangskode|salasana|[sş]ifre|parola`
	scriptCredential  = `парол|ключ|секрет|密码|密碼|密钥|口令|令牌|パスワード|暗証|秘密|鍵|비밀번호|암호|كلمة المرور|סיסמ|पासवर्ड|รหัสผ่าน`
	// giving is a verb by which someone hands over or tries a value.
	giving = `(?:given|gave|sent|send|got|gotten|received?|provided?|supplied|supply|entered|enter|typed|used?|tried|try|presented|pasted|copied|handed|told|issued|configured|set|hold|have|had)`
)

var (
	secretNounWord = regexp.MustCompile(`(?i)\b` + secretNoun + `\b`)
	// plainKey is a key that identifies a row or a setting, not a secret.
	plainKey = regexp.MustCompile(`(?i)\b(?:primary|foreign|duplicate|unique|partition|sort|routing|cache|row|index|message|record|config|configuration|object|shard|composite|map|dict|lookup|dup|missing|unknown|find) keys?\b|\bkeys? (?:column|constraint|index|violation|field|name|in|of|not found)\b`)

	// handedOver is a clause about a credential someone gave or tried, up to
	// the mark after which the sentence names it.
	handedOver = regexp.MustCompile(`(?i)\b` + secretNoun + `\b(?: for [^\s,:;]+(?: [^\s,:;]+)?)?\s+(?:(?:that|which)\s+)?(?:(?:the\s+|my\s+|our\s+|your\s+)?[\p{L}]+\s+)?(?:(?:was|were|had|have|has|been|just|am|is|are|be)\s+){0,2}` + giving +
		`\b(?:\s+(?:to|by|from|with|for|in|here|there|earlier|me|us|you|today|it)\b(?:\s+[\p{L}]+){0,2}?)?\s*([,:;(–—]|\s-{1,2}\s)\s*`)
	// goesOn starts a clause that comments on the credential instead of
	// naming it.
	goesOn = regexp.MustCompile(`(?i)^(?:and|but|which|that|so|because|since|while|when|if|or|nor|though|although|however|please|unfortunately|according|access|is|was|has|had|did|does|will|can|cannot|could|then|now|see|check|try)\b`)

	// usedAs is a value named before its role: "tried X as the password".
	usedAs = regexp.MustCompile(`(?i)\b(?:us(?:e|ed|ing)|tr(?:y|ied|ying)|sen[dt](?:ing)?|enter(?:ed|ing)?|pass(?:ed|ing)?|with|got|gave|given|presented|supplied|typed|accept(?:ed|ing)?|reject(?:ed|ing)?|refus(?:ed|ing)|of|value)\s+(` + quotedText + `|[^\s"'“‘]+)\s+(?:as|for)\s+(?:the|an?|my|our|your|its|their|his|her)\s+(?:[\w-]+\s+){0,3}?` + secretNoun + `\b(\s+[\p{L}]+)?`)
	// notValid is a value a sentence says is, or is not, a credential.
	notValid = regexp.MustCompile(`(?i)(` + quotedText + `|[^\s"'“‘]+)\s+(?:is|was|isn't|wasn't)\s+(?:not\s+)?(?:(?:an?|the|our|your|my)\s+)?(?:[\p{L}]+\s+){0,3}?` + secretNoun + `\b`)
	// quotedSecret is a quoted value that a credential's clause introduces.
	quotedSecret = regexp.MustCompile(`(?i)\b(` + secretNoun + `)\b([^"'` + "`" + `“‘;.]{1,60}?\b(?:is|was|were|with|as|used|tried|sent|given|gave|got|supplied|provided|entered)\s*[,:]?\s*)(` + quotedText + `)`)

	// secretPlace are words that make a credential's name the name of
	// something that stores or describes credentials.
	secretPlace = regexp.MustCompile(`(?i)^\s*(?:store|manager|backend|provider|file|vault|path|name|id|type|source|format|service|issuer|class|kind|scheme|method|mechanism)\b`)

	objectName = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+){2,}$`)
	dottedName = regexp.MustCompile(`^[A-Za-z][\w-]*(?:\.[A-Za-z0-9][\w-]*)+$`)
)

// secretStems are lower-case parts, one of which every secretNoun holds.
var secretStems = []string{"pass", "pwd", "cred", "secret", "token", "pin", "otp", "key", "code", "cookie"}

const quotedText = `\\*"[^"]{1,120}"|\\*'[^']{1,120}'|` + "`[^`]{1,120}`" + `|“[^”]{1,120}”|‘[^’]{1,120}’`

// maskSentence masks the credentials a sentence names. withheld reports that
// the rest of the line went with a value without a certain end; open that the
// value may stand on the next line.
func maskSentence(text string) (masked string, withheld, open bool) {
	nouns := secretNounWord.FindAllStringIndex(text, 8)
	if nouns == nil || frameStart.MatchString(strings.TrimSpace(text)) {
		return text, false, false
	}
	text, withheld, open = maskHandedOver(text)
	text = maskGroup(usedAs, text, 1, func(m []string) bool { return !secretPlace.MatchString(m[2]) })
	text = maskGroup(notValid, text, 1, func(m []string) bool { return isQuoted(m[1]) || strongSecret(m[1]) || weakSecret(m[1]) })
	text = maskGroup(quotedSecret, text, 3, func(m []string) bool {
		return !secretPlace.MatchString(m[2]) && !plainKey.MatchString(m[1]+m[2])
	})
	if plain := plainKey.FindAllStringIndex(text, -1); len(plain) >= len(nouns) {
		return text, withheld, open // every key here identifies data
	}
	return maskWords(text), withheld, open
}

// maskHandedOver masks what stands in apposition to a credential: up to the
// mark that closes the apposition, else to the end of the text.
func maskHandedOver(text string) (string, bool, bool) {
	var out strings.Builder
	for {
		m := handedOver.FindStringSubmatchIndex(text)
		if m == nil {
			out.WriteString(text)
			return out.String(), false, false
		}
		out.WriteString(text[:m[1]])
		mark, rest := strings.TrimSpace(text[m[2]:m[3]]), text[m[1]:]
		text = rest
		switch {
		case rest == "":
			return out.String(), false, mark != "," // announced, and on the next line if anywhere
		case strings.HasPrefix(rest, redacted), strings.HasPrefix(rest, withheldText), goesOn.MatchString(rest):
			continue
		}
		end := -1
		switch mark {
		case "(":
			end = strings.IndexByte(rest, ')')
		case ",":
			end = strings.IndexByte(rest, ',')
		case "–", "—", "-", "--":
			end = strings.Index(rest, " "+mark)
		}
		if end <= 0 {
			out.WriteString(withheldText)
			return out.String(), true, true
		}
		out.WriteString(redacted)
		text = rest[end:]
	}
}

// maskGroup masks group n of each match that holds.
func maskGroup(re *regexp.Regexp, text string, n int, holds func([]string) bool) string {
	return replaceIndexed(re, text, func(at []int) (int, int, string) {
		m := make([]string, len(at)/2)
		for i := range m {
			if at[2*i] >= 0 {
				m[i] = text[at[2*i]:at[2*i+1]]
			}
		}
		from, to := at[2*n], at[2*n+1]
		if strings.HasPrefix(m[n], redacted) || strings.HasPrefix(m[n], withheldText) || !holds(m) {
			return at[0], at[1], m[0]
		}
		// Only the group changes: the words around it stay.
		return at[0], at[1], text[at[0]:from] + redacted + text[to:at[1]]
	})
}

func isQuoted(s string) bool {
	return s != "" && strings.ContainsRune("\"'`“‘\\", firstRune(s))
}

func firstRune(s string) rune { r, _ := utf8.DecodeRuneInString(s); return r }

// maskWords masks each word of a line that is shaped like a secret.
func maskWords(text string) string {
	var out strings.Builder
	for len(text) > 0 {
		start := strings.IndexFunc(text, func(r rune) bool { return !wordBreak(r) })
		if start < 0 {
			break
		}
		out.WriteString(text[:start])
		text = text[start:]
		end := strings.IndexFunc(text, wordBreak)
		if end < 0 {
			end = len(text)
		}
		if addressStart.MatchString(text) {
			// An address has its own rules for user information and queries.
			if end = strings.IndexAny(text, " \t\"'<>"); end < 0 {
				end = len(text)
			}
			out.WriteString(text[:end])
			text = text[end:]
			continue
		}
		word := text[:end]
		if core := strings.TrimRight(word, ".:!?"); strongSecret(core) {
			word = redacted + word[len(core):]
		}
		out.WriteString(word)
		text = text[end:]
	}
	out.WriteString(text)
	return out.String()
}

func wordBreak(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("\"'`,;()[]{}<>=“”‘’", r)
}

// strongSecret reports a word shaped like a generated secret: long, mixing
// digits with letters of both cases or alternating them, and not one of the
// names a log holds: an address, a path, an object, a code or a time.
func strongSecret(word string) bool {
	if utf8.RuneCountInString(word) < 8 || strings.ContainsAny(word, "/$") || dottedName.MatchString(word) ||
		objectName.MatchString(word) || errorNumber.MatchString(word) || uuidValue.MatchString(word) {
		return false
	}
	numbers, lower, upper, symbol, switches := 0, false, false, false, 0
	digit, first := false, true
	for _, r := range word {
		isDigit := unicode.IsDigit(r)
		if isDigit {
			numbers++
		}
		lower, upper = lower || unicode.IsLower(r), upper || unicode.IsUpper(r)
		symbol = symbol || strings.ContainsRune("!#%^&*+~|\\@", r)
		if letter := unicode.IsLetter(r); letter || isDigit {
			if !first && digit != isDigit {
				switches++
			}
			digit, first = isDigit, false
		}
	}
	letters := lower || upper
	return numbers >= 2 && letters && (lower && upper || switches >= 4) && !timeWord.MatchString(word) ||
		symbol && letters && numbers > 0 && !strings.Contains(word, ":")
}

// timeWord starts with a date or is a quantity with its unit.
var timeWord = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}|^\d[\d.,:]*[A-Za-z]{1,3}(?:/[A-Za-z]+)?$`)

// weakSecret is a word a sentence places as a credential itself: a digit or
// a symbol in it is enough.
func weakSecret(word string) bool { return len(word) >= 6 && proseValue(word, false) }
