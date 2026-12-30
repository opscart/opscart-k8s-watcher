package logsignal

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What of an application's own words may leave the read. Every text taken
// from a log passes release before anything is shown, derived from it or
// put in a request, whichever way it was recognized.
//
// The rules that mask credentials (credential_value.go, credential_prose.go,
// redact.go) look for one by its label or shape. A secret needs neither: a
// passphrase is ordinary words, and a sentence in any language may announce
// it. So release asks the opposite question: what shows that these words
// are safe? Only these do:
//
//   - The clause states a problem, does not concern a credential, and its
//     record was marked as an error or is a failed run's last output. Its
//     words are kept, except those that look generated.
//   - The clause is an English sentence of such a record: the report's own
//     account of what happened. The local answer keeps its ordinary words;
//     text that leaves the cluster does not (releaseOutbound).
//   - The word is one of a closed vocabulary of plain and operational words
//     (plain_words.go), or a form with a fixed meaning such as a date.
//
// Anything else is masked, and a clause that is mostly masked is withheld.
// A secret made of ordinary words, inside such a sentence that has nothing
// to do with credentials by any of its words, is not recognized.

// vetting is how much of a clause may be kept, from most to least.
type vetting int

const (
	vetOpen   vetting = iota // everything that does not look generated
	vetWords                 // ordinary words, and of everything else what vetPlain keeps
	vetNames                 // plain words, numbers and names shaped like identifiers
	vetPlain                 // plain words, short numbers, settings, paths and hosts
	vetSecret                // the same, and numbers only with a word that says what they count
)

var (
	// clauseMark separates the clauses of a message, and lines joined into one.
	clauseMark = regexp.MustCompile(`[.!?;。；]\s+|\s+(?:/|\||…|–|—|-{1,2})\s+|\n+`)
	// introducer sets off what a clause announces.
	introducer = regexp.MustCompile(`:\s+|：\s*|\s*(?:->|=>|→|⇒|＝)\s*`)
	// credentialTopic are words for something that grants access, in the
	// languages logs are commonly written in. It only makes release stricter.
	credentialTopic = regexp.MustCompile(`(?i)\b(?:` + secretNoun + `|pass(?:key|phrase|code)s?|(?:recovery|backup|verification|unlock|pairing|one[- ]time|temporary) (?:codes?|values?)|phrases?|mnemonics?|confidential|private|bearer|` +
		`contrase[nñ]as?|claves?|secretos?|senhas?|segredos?|mots? de passe|identifiants?|jetons?|passw[oö]rte?r?|kennw[oö]rte?r?|schl[uü]ssel|geheimniss?e?|geheim\w*|parol[ae]|chiav[ei]|segret[oi]|wachtwoord(?:en)?|sleutels?|has[lł][oa]|klucz\w*|l[oö]senord|adgangskode|salasana|[sş]ifre|parola)\b` +
		`|парол|ключ|секрет|密码|密碼|密钥|口令|令牌|パスワード|暗証|秘密|鍵|비밀번호|암호|كلمة المرور|סיסמ|पासवर्ड|รหัสผ่าน`)

	fixedForm = regexp.MustCompile(`^(?:\d{4}[-/]\d{2}[-/]\d{2}(?:T\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?|\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|-\d{1,2}:\d{2})?` + // times
		`|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?|:\d{2,5}` + // addresses and ports
		`|\d{4}-(?:\d{2}|[QWH]\d{1,2})|v?\d{1,4}(?:\.\d{1,6}){1,3}|v\d{1,3}(?:(?:alpha|beta)\d)?` + // versions and decimals
		`|(?:\d{1,6}(?:[.,]\d{1,6})?(?:%|[nuµm]?s|min|[mhdxBkKgl]|[mkc][mg]|[kKMGTPE]i?[Bb]?|/s)){1,3}(?:/(?:s|h|kg|min))?)$`) // quantities, also "31m10s"
	statedNumber = regexp.MustCompile(`^#?-?\d[\d.,]*%?$`)
	countWord    = regexp.MustCompile(`(?i)^(?:line|code|status|port|version|attempts?|exit|errors?|http|after|than|revision|generation|partition|epoch|limit|error_code|index)$`)
	labelToken   = regexp.MustCompile(`^\[[A-Z][A-Z_ ]*(?:_\d{1,3})?\]$|^\[(?:object|arguments|environment|address|encoded value|private key) (?:omitted|withheld)\]$`)
	pathForm     = regexp.MustCompile(`^(?:\.{0,2}/)?[\w.@+~-]+(?:/[\w.@+~-]+)+/?(?::\d+)*$|^/[\w.@+~-]+$`)
	// ordinaryWord is a word as sentences have them, or a short label such as K-3 or NORTH-3.
	ordinaryWord = regexp.MustCompile(`^[A-Za-z]?[a-z]+(?:['’][a-z]{1,2}|[-:][a-z]+)?$|^[A-Za-z]{1,3}-?\d{1,2}$|^(?:[A-Z]{4,12}|[A-Za-z][a-z]{3,11})-\d{1,2}$`)
	// labelledNumber is a short number with what it counts, as pid:23.
	labelledNumber = regexp.MustCompile(`^([a-z]+):\d{1,3}$`)
	settingForm    = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
	identifier     = regexp.MustCompile(`^[\p{L}\p{N}_$@*<>&]+(?:[-._:/$@#+\\]+[\p{L}\p{N}_$@*<>&]+)*(?:\(\))?$`)

	releasedWord = regexp.MustCompile(`\[(?:object|arguments|environment|address|encoded value|private key) (?:omitted|withheld)\]|\[[A-Z][A-Z_]*(?:_\d{1,3})?\]|[^\s"'` + "`" + `“”‘’«»(){}\[\]<>,;=]+`)
	quotedWords  = regexp.MustCompile(`"([^"]{3,200})"|'([^']{3,200})'(?:$|[^\p{L}])|` + "`([^`]{3,200})`" + `|“([^”]{3,200})”|«([^»]{3,200})»`)
	maskRun      = regexp.MustCompile(`\[REDACTED\](?:\s*\[REDACTED\])+`)
)

// standing is what the place of a message in the log says about it.
type standing int

const (
	printed  standing = iota // what a run printed last: only a stated problem has a claim to be seen
	reported                 // a record marked as an error
	thrown                   // the message of an exception
)

// release keeps what of a sanitized message the dashboard may show to the
// operator who asked for the analysis.
func release(text string, as standing) string { return releaseFor(text, as, nil) }

// releaseOutbound is release for text that leaves the cluster. No sentence
// vouches for its words here: whether one states a problem is itself read
// from words, and a sentence that hands over a value has some of them too
// ("nobody but the owner should know ..."). Only the closed vocabulary
// stays, with the words the disclosure policy vouches for, and, where an
// operation failed, the names of what it concerned. words may be nil.
func releaseOutbound(text string, as standing, words func(string) bool) string {
	if words == nil {
		words = func(string) bool { return false }
	}
	return releaseFor(text, as, words)
}

// Disclose is the last check of a finished line before it leaves the
// cluster, whichever rule composed it: frames and fields never pass
// release. It masks credentials and every word that looks generated.
// What fixed finds, such as the aliases of the caller's policy, stays.
func Disclose(line string, fixed func(string) []Span) string {
	var h holder
	line = h.take(free(line), fixed)
	if exposed(line) {
		line, _ = RedactCredentials(line)
	}
	return h.restore(releasedWord.ReplaceAllStringFunc(line, func(token string) string {
		word := strings.TrimLeft(strings.TrimRight(token, ".:!?…"), "*&!")
		switch {
		case word == "" || labelToken.MatchString(token) || copyName.MatchString(word):
			return token
		case strings.Contains(word, "://"):
			return releaseAddress(token)
		case generated(word):
			return redacted + token[strings.LastIndex(token, word)+len(word):]
		}
		return token
	}))
}

// releaseFor is release for a provider when words is set.
func releaseFor(text string, as standing, words func(string) bool) string {
	var out strings.Builder
	secret, announced := false, false
	for text != "" {
		clause, mark := text, ""
		if loc := clauseMark.FindStringIndex(text); loc != nil {
			clause, mark = text[:loc[0]], text[loc[0]:loc[1]]
		}
		text = text[len(clause)+len(mark):]
		states := statesProblemPart(clause)
		if states {
			announced = false
		}
		out.WriteString(releaseClause(clause, as, words, states, &secret, &announced))
		out.WriteString(mark)
	}
	return strings.TrimSpace(maskRun.ReplaceAllString(out.String(), redacted))
}

// releaseClause vets each part of one clause that a colon or arrow sets off.
// secret is set from the first mention of a credential to the end of the
// message, announced after a neutral sentence that introduces something.
func releaseClause(clause string, as standing, words func(string) bool, states bool, secret, announced *bool) string {
	outbound := words != nil
	var out strings.Builder
	whole := clause
	before := ""
	for clause != "" {
		part, mark := clause, ""
		if loc := introducer.FindStringIndex(clause); loc != nil {
			part, mark = clause[:loc[0]], clause[loc[0]:loc[1]]
		}
		clause = clause[len(part)+len(mark):]
		told := *secret // a credential was named before this part
		if !outbound || !maskedScheme.MatchString(part) {
			*secret = *secret || namesCredential(part)
		}
		says := statesProblemPart(part)
		introduced := before != "" && (outbound || len(strings.Fields(before)) >= 2) && !throwableEnd.MatchString(before)
		how := vetOpen
		switch {
		case before == "" && strings.HasPrefix(mark, ":") && leadingCode.MatchString(part) && !told:
			out.WriteString(part + mark) // the error number a message starts with
			continue
		case codeBetween(before, part, mark, clause):
			out.WriteString(part + mark)
			continue
		case told && before != "" && !says && !bounded.MatchString(part):
			out.WriteString(withholdPart(part) + mark)
			before = part
			continue
		case *secret:
			how = vetSecret
		case introduced && !says && !statesProblemPart(before):
			how, *announced = vetPlain, true
		case !outbound && !*announced && !says && as != printed && (introduced || !states) && sentenceWord.MatchString(part):
			how = vetWords // the report's own account of what happened
		case *announced && !says || !states && !(as != printed && says):
			how = vetPlain
			if as == thrown && !*announced && part == whole {
				if subject := openingSubject(part); subject != "" {
					out.WriteString(subject)
					part = part[len(subject):]
				}
			}
		case introduced && !says && !sentenceWord.MatchString(part):
			how = vetNames
		}
		if outbound && how < vetPlain {
			how = vetPlain
			if namesFailedObject(part) {
				how = vetNames
			}
		}
		out.WriteString(vet(part, how, words) + mark)
		before = part
	}
	return out.String()
}

var (
	// settledLabel is a credential's label with its value masked whole, or
	// withheld with everything after it.
	settledLabel = regexp.MustCompile(`[\w.-]+["'\\]*\s*(?:=>|[=:])\s*["'\\]*(?:(?i:bearer|basic|digest|token)\s+)?\[(?:REDACTED|WITHHELD)\]["'\\]*`)
	// maskedScheme is a credential masked whole that a bracket sets off from
	// what the sentence says next: "(Authorization: Bearer [REDACTED]): ...".
	maskedScheme = regexp.MustCompile(`^\s*(?i:bearer|basic|digest|token)\s+\[REDACTED\]["']?[)\]}]\s*$`)
	filePath     = regexp.MustCompile(`(?:^|[\s"'=(])\.{0,2}/[\w.@+~-]+(?:/[\w.@+~-]+)+`)
	leadingCode  = regexp.MustCompile(`^\s*[A-Z]{2,6}-?\d{4,8}$`)
	// bounded starts with a value an earlier rule masked up to its end.
	bounded = regexp.MustCompile(`^[\s"'\x60(\\]*(?:(?i:bearer|basic|digest|token)\s+)?\[REDACTED\]`)
)

// codeBetween reports an error number between a failure and what it says:
// "acquiring failed: ABCDE1234567: the certificate is expired". After a word
// for a credential the same form is as likely its value.
func codeBetween(before, part, mark, after string) bool {
	if before == "" || !strings.HasPrefix(mark, ":") || !leadingCode.MatchString(part) || !statesProblemPart(before) || !statesProblemPart(after) {
		return false
	}
	words := strings.Fields(before)
	return !namesCredential(words[len(words)-1])
}

// sentenceWord is a word that makes the words around it a sentence.
var sentenceWord = regexp.MustCompile(`(?i)\b(?:is|are|was|were|has|have|had|be|been|the|a|an|for|to|of|by|in|on|at|from|with|when|while|because|until|after|before|during|and|or)\b`)

// subjectWord is an ordinary word that opens a sentence.
var subjectWord = regexp.MustCompile(`^\s*[A-Za-z][a-z]{2,}\s`)

// openingSubject is the first word of an exception's message when all that
// follows is plain. Such a message is a sentence about its first word, and
// nothing stands before that word that could have announced it as a value.
func openingSubject(message string) string {
	subject := subjectWord.FindString(message)
	rest := message[len(subject):]
	if subject == "" || len(strings.Fields(rest)) < 2 || vet(rest, vetPlain, nil) != rest {
		return ""
	}
	return subject
}

// throwableEnd is an exception type before the colon of its message.
var throwableEnd = regexp.MustCompile(`(?:Exception|Error|Failure|Fault|Err|Panic)["'\])]*$`)

// decimal is a number with a fraction. In a time such as 1798087207.531 the
// fraction is no HTTP status.
var decimal = regexp.MustCompile(`\d+\.\d+`)

// statesProblemPart is statesClosing without the record's own header, whose
// level is no statement. That something is something else ("the value is
// ...") states no problem.
func statesProblemPart(text string) bool {
	text = decimal.ReplaceAllString(recordBody(text), " ")
	return statesClosing(text) || operation(text) != ""
}

// namesFailedObject reports a clause that says which operation failed, or
// what condition something is in: a name in it is that of the thing.
func namesFailedObject(part string) bool {
	return operation(part) != "" || messageCondition(part) != investigation.ConditionNone
}

// namesCredential reports a word for a credential, other than a key that
// identifies data, a file, and a label whose value is already masked whole.
func namesCredential(text string) bool {
	text = filePath.ReplaceAllString(settledLabel.ReplaceAllString(text, " "), " ")
	topics := credentialTopic.FindAllString(text, 8)
	return len(topics) > len(plainKey.FindAllString(text, 8))
}

// withholdPart is what stays of words that may be a credential: nothing but
// marks an earlier rule left.
func withholdPart(part string) string {
	if part = strings.TrimSpace(part); part == "" || part == redacted {
		return part
	}
	return withheldText
}

// vet masks the words of part that may not be kept. When most of them may
// not, what is left says little and hints at the rest, so all is withheld.
// words, which may be nil, vouches for more of them, except in a clause that
// concerns a credential.
func vet(part string, how vetting, words func(string) bool) string {
	if how == vetOpen {
		// Words set apart by quotes are a value of the sentence around them.
		part = replaceIndexed(quotedWords, part, func(at []int) (int, int, string) {
			for g := 2; g < len(at); g += 2 {
				if at[g] >= 0 {
					in := part[at[g]:at[g+1]]
					if strings.Contains(in, " ") && !statesClosing(in) {
						in = vet(in, vetNames, words)
					}
					return at[g], at[g+1], in
				}
			}
			return at[0], at[1], part[at[0]:at[1]]
		})
	}
	kept, masked, numbers, last := 0, 0, 0, ""
	vetToken := func(token string, value bool) string {
		if labelToken.MatchString(token) {
			last = ""
			return token
		}
		if heldToken.MatchString(token) {
			kept, numbers, last = kept+1, 0, ""
			return token
		}
		word := strings.TrimLeft(strings.TrimRight(token, ".:!?…"), "*&!")
		if word == "" {
			return token
		}
		if strings.Contains(word, "://") {
			kept, last = kept+1, word
			return releaseAddress(token)
		}
		if statedNumber.MatchString(word) || len(word) == 1 {
			numbers++
		} else {
			numbers = 0
		}
		labelled := value && how == vetNames && identifier.MatchString(word) && !generated(word) && plainWord(last) && !namesCredential(last)
		if (labelled || keepWord(word, last, how) || words != nil && how != vetSecret && !generated(word) && words(word)) && (how == vetOpen || numbers < 3) {
			kept, last = kept+1, word
			return token
		}
		masked, last = masked+1, word
		return redacted + token[strings.LastIndex(token, word)+len(word):]
	}
	out := replaceIndexed(releasedWord, part, func(at []int) (int, int, string) {
		return at[0], at[1], vetToken(part[at[0]:at[1]], at[0] > 0 && part[at[0]-1] == '=')
	})
	if how == vetSecret && masked > 0 && masked >= kept || how != vetOpen && masked > kept {
		return withheldText
	}
	return out
}

func keepWord(word, last string, how vetting) bool {
	if fixedForm.MatchString(word) {
		return how != vetSecret || len(word) > 5 || countWord.MatchString(last) || word[0] == 'v' || strings.Trim(word, digits) != ""
	}
	if statedNumber.MatchString(word) {
		n := len(strings.Trim(word, "#-%"))
		return how == vetOpen || how != vetSecret && n <= 3 || countWord.MatchString(last) && n <= 5
	}
	if generated(word) {
		return false
	}
	if len(word) == 1 && how != vetSecret || throwableEnd.MatchString(word) {
		return true
	}
	if how == vetOpen || plainWord(strings.ReplaceAll(word, "_", "-")) || secretNounWord.FindString(word) == word || settingForm.MatchString(word) || pathForm.MatchString(word) && nameParts(word) {
		return true
	}
	if (dottedName.MatchString(word) || hostName.MatchString(strings.ToLower(word)) && strings.Contains(word, ".")) && nameParts(word) {
		return true
	}
	if how == vetWords && ordinaryWord.MatchString(word) {
		return true
	}
	if m := labelledNumber.FindStringSubmatch(word); m != nil && how != vetSecret && plainWord(m[1]) && !namesCredential(m[1]) {
		return true
	}
	if strings.Count(word, "-") > 2 {
		return false // more words than a name needs: as likely a passphrase
	}
	return how == vetNames && identifier.MatchString(word) && nameParts(word) && (strings.ContainsAny(word, "-._:/") || camelHump(word))
}

// releaseAddress masks the parts of an address that look generated. Its user
// information and query are already gone.
func releaseAddress(address string) string {
	scheme, rest, _ := strings.Cut(address, "://")
	parts := strings.Split(rest, "/")
	for i, part := range parts {
		if name := strings.TrimRight(part, ".,;:!?"); generated(name) {
			parts[i] = redactedSegment + part[len(name):]
		}
	}
	return scheme + "://" + strings.Join(parts, "/")
}

func camelHump(word string) bool { _, _, _, humps := shape(word); return humps > 0 }

// generated reports a word that looks made up by a program or chosen as a
// secret, wherever it stands: letters and digits mixed inside one part of
// it, or letters no word is spelled with. Names people give things keep
// their number apart, or short, as in "lane-4", "s3" or "NUTS-DE7".
func generated(word string) bool {
	if fixedForm.MatchString(word) || errorForm.MatchString(word) || throwableEnd.MatchString(word) && !credentialShaped(word) {
		return false
	}
	if m := sourceLine.FindStringSubmatch(word); m != nil {
		return generated(m[1])
	}
	if nodeName.MatchString(word) || hashEnd.MatchString(word) {
		return false
	}
	mixed, numbered := 0, 0
	for _, part := range strings.FieldsFunc(word, func(r rune) bool { return strings.ContainsRune("/._:-@+$\\#&*~|", r) }) {
		number, letters, vowels, total := 0, 0, 0, utf8.RuneCountInString(part)
		for _, r := range strings.ToLower(part) {
			switch {
			case unicode.IsDigit(r):
				number++
			case r > unicode.MaxASCII:
				letters, vowels = letters+1, vowels+1 // no rule for how its words are spelled
			case unicode.IsLetter(r):
				letters++
				if strings.ContainsRune("aeiouy", r) {
					vowels++
				}
			}
		}
		if number > 0 {
			numbered++
		}
		switch {
		case number == 0 && letters >= 9 && vowels*7 < letters && !settingForm.MatchString(word):
			return true
		case number > 0 && letters > 0:
			mixed++
			if total >= 4 && !numberedName.MatchString(part) && !fixedForm.MatchString(part) && (total >= 6 || !shortNumbered.MatchString(part)) {
				return true
			}
		}
	}
	return mixed > 1 && numbered > 2 || strings.ContainsAny(strings.TrimRight(word, "!*"), "!^~") && numbered > 0 || strongSecret(word)
}

var (
	// errorForm is an error number with its letters, as a product prints it.
	errorForm = regexp.MustCompile(`^(?:[A-Z]{1,5}-\d{3,5}|[A-Z]{1,4}\d{3,5}|[A-Z]{2}\d{3})$`)
	// sourceLine is a source file and line, as a frame prints them.
	sourceLine = regexp.MustCompile(`^([\w$-]+)\.[a-z]{1,5}:\d{1,5}(?::\d{1,4})?$`)
	// nodeName is a program's name at its host's address.
	nodeName = regexp.MustCompile(`^[a-z][a-z_-]*@(?:\d{1,3}\.){3}\d{1,3}$`)
	// numberedName is an infrastructure noun with its number, or a technical
	// name that holds one, as Java libraries do ("...4j").
	numberedName = regexp.MustCompile(`(?i)^(?:(?:node|worker|shard|lane|zone|pod|replica|partition|broker|region|rack|host|server|pool|queue|stage|step|task|job|thread|cluster|volume|disk|bucket|cell|site|line|slot|group|vertex|level|phase|attempt|exec|proc|instance|segment|topic|table|index|batch)\d{1,3}|(?:sha|md|rsa|aes|utf|int|uint|float|base|ipv|http|ed|tls|tlsv|x|h|arm|amd|win|linux|log4|ext|psr|iso|jsr)\d{1,5}(?:gcm|cbc|le|be|j|j2)?|[a-z]{2,10}4j)$`)
	// hashEnd is a name in plain words with a short hash, as Kubernetes and
	// message brokers give to copies.
	hashEnd = regexp.MustCompile(`^[a-z]{3,}(?:-[a-z]{3,}){0,3}-[0-9a-f]{4}$`)
	// shortNumbered is a short name with its number at the end.
	shortNumbered = regexp.MustCompile(`^(?:[A-Za-z]{1,3}\d{1,2}|[a-z]+\d|[fiu]\d{2,3})$`)
)

// vouched reports that every part of a value derived from a message still
// stands in what release kept of that message.
func vouched(value, released string) bool {
	released = strings.ToLower(released)
	for _, part := range strings.FieldsFunc(strings.ToLower(value), func(r rune) bool { return r == '_' || r == '/' }) {
		if part != redactedSegment && !strings.Contains(released, part) {
			return false
		}
	}
	return true
}

const redactedSegment = "[redacted]"
