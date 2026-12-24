package logsignal

import (
	"regexp"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What a stated reason asserts, read from how English states a problem: a
// thing and its state, a requirement and what was found, one value compared
// with another, something held by another party. The patterns hold verbs and
// comparisons only, never a product, a business term or an exception name.
// The input is the sanitized, bounded reason; a phrase that is not made of
// name-like words is not kept, so a check never quotes a masked value or an
// instruction found in a log.

const maxPhraseWords = 7

// statementRule reads one clause. Its groups are the subject, the state and
// the other side, in the order given by at; zero is none.
type statementRule struct {
	needs string // the clause must hold this; empty always runs
	re    *regexp.Regexp
	to    investigation.Assertion
	at    [3]int
}

var (
	clauseEnd  = regexp.MustCompile(`[.!?;]\s+|\s/\s|\s+\x{2026}\s*|\s+-\s+`)
	ending     = regexp.MustCompile(`(?i),? (?:exiting|stopping|aborting|quitting|giving up)$`)
	unrunnable = regexp.MustCompile(`(?i)(/[\w./-]+)["']?: exec format error`)
	because    = regexp.MustCompile(`(?i)\b(?:because|since|as)\s+(?:of\s+)?(?:the\s+)?`)
	colon      = regexp.MustCompile(`:\s+`)

	stateWords = `(?:(?:turned|switched|taken) (?:off|down|offline)|\w{3,}(?:ed|en)|closed|stale|full|empty|offline|down|busy|pending|draft|inactive|read-only|paused|effective|active|ready|online|open)`

	statementRules = []statementRule{
		{"line ", regexp.MustCompile(`["']?(/?[\w./-]+\.[a-z]{2,5})["']?[,:]? (?:[\w: ]{0,40}: )?(?:at |on )?(line \d{1,6})\b`), investigation.AssertContent, [3]int{1, 2, 0}},
		{"lready in use", regexp.MustCompile(`(?i)^(?:.*\s)?(address|port)\s+(?:is )?already in use\b[:\s]*(.*)$`), investigation.AssertInUse, [3]int{1, 0, 2}},
		{" lock", regexp.MustCompile(`(?i)\b(?:waiting for|waiting on|wait for|obtain|acquire|obtaining|acquiring|get)\s+(?:the |a |an )?((?:[\w-]+ )?lock\b.*)$`), investigation.AssertHeld, [3]int{1, 0, 0}},
		{" by ", regexp.MustCompile(`(?i)^(.+?) (?:is|was|are) (?:already |still |currently )?(?:held|locked|owned|in use|used|claimed|reserved|taken|leased) by (.+?)(?: and .+)?$`), investigation.AssertHeld, [3]int{1, 0, 2}},
		{"uthentication failed for", regexp.MustCompile(`(?i)\bauthentication failed for ((?:user|role|account|login|client|principal) .+)$`), investigation.AssertLogin, [3]int{1, 0, 0}},
		{" cannot ", regexp.MustCompile(`(?i)\buser "?([^"\s]+)"? cannot (\w+) resource "?([\w./-]+)"?`), investigation.AssertDenied, [3]int{1, 2, 3}},
		{"nknown ", regexp.MustCompile(`(?i)\bunknown ([a-z]+ ["'][^"']+["'])`), investigation.AssertAbsent, [3]int{1, 0, 0}},
		{"et ", regexp.MustCompile(`\b[Ss]et ([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b`), investigation.AssertUnset, [3]int{1, 0, 0}},
		{" to ", regexp.MustCompile(`(?i)^(.+?) (?:is|are) not (?:authorized|permitted|allowed) to (?:perform:? )?([\w:]+)(?: (?:on|for|in)(?: resource:?)? (.+))?$`), investigation.AssertDenied, [3]int{1, 2, 3}},
		{" be ", regexp.MustCompile(`(?i)^(.+?) (must be .+?)(?:,? (?:but|and) (?:was|is|got|found) (.+))?$`), investigation.AssertRequires, [3]int{1, 2, 3}},
		{" ", regexp.MustCompile(`(?i)^(.+?) ((?:requires|needs|expects|supports|accepts only|allows only) .+?)(?:,? (?:but|and only|while|and|got) (.+))?$`), investigation.AssertRequires, [3]int{1, 2, 3}},
		{" ", regexp.MustCompile(`(?i)^(.+?) ((?:does|do) not match|differs? from|conflicts? with|overlaps?(?: with)?|exceeds?|exceeded|(?:is|are) (?:over|beyond|short of|behind|ahead of|below|above|outside|different from|\w+er than)) (.+?)(?: by [\d.,]+.*)?$`), investigation.AssertDiffers, [3]int{1, 2, 3}},
		{" ", regexp.MustCompile(`(?i)^(.+?) (?:is|are|was) not (?:allowed|supported|permitted|accepted|valid|recognized)(?: (?:for|by|in|with) (.+))?$`), investigation.AssertRejected, [3]int{1, 0, 2}},
		{" ", regexp.MustCompile(`(?i)^(.+?) (?:does not exist|(?:was|is|could|cannot|can)(?: be)? ?not (?:be )?found|not found)\b.*$`), investigation.AssertAbsent, [3]int{1, 0, 0}},
		{"o ", regexp.MustCompile(`(?i)^(?:there (?:is|was) )?(?:no|missing) (.+?)(?: (?:was |is |were )?(?:found|exists?|configured|defined|available|published|registered))?$`), investigation.AssertAbsent, [3]int{1, 0, 0}},
		{" ", regexp.MustCompile(`(?i)^(.+?) (?:is|was|are|has) (?:not (?:been )?(?:set|defined|configured|provided|specified)|missing|required|undefined)\b.*$`), investigation.AssertUnset, [3]int{1, 0, 0}},
		{"ll ", regexp.MustCompile(`(?i)\ball (.+?) (?:are|is|were) (?:already )?(?:taken|used|in use|occupied|assigned|reserved)\b`), investigation.AssertExhausted, [3]int{1, 0, 0}},
		{" u", regexp.MustCompile(`(?i)^(.+?) (?:is|was|are|were|has been) (?:all )?used up\b.*$`), investigation.AssertExhausted, [3]int{1, 0, 0}},
		{"xhausted", regexp.MustCompile(`(?i)^(.+?) (?:is |was |are |has been )?(?:fully |completely )?exhausted\b.*$`), investigation.AssertExhausted, [3]int{1, 0, 0}},
		{" ", regexp.MustCompile(`(?i)^(.+?) (?:is|are|has been|have been|remains) (?:currently |still |fully |already |temporarily |now )?((?:in (?:\w+ ){0,2}(?:mode|maintenance|progress))|under (?:an? )?\w+(?: (?:halt|hold|review|maintenance|embargo|lock|freeze|control|investigation))?)\b.*$`), investigation.AssertState, [3]int{1, 2, 0}},
		{" ", regexp.MustCompile(`(?i)^(.+?) (?:is|are|has(?: not)? been|have(?: not)? been|remains) ((?:not (?:yet )?)?)(?:currently |still |fully |already |temporarily |now )?(` + stateWords + `(?: until [\w:-]+)?)\b.*$`), investigation.AssertState, [3]int{1, 3, 0}},
		{"ing ", regexp.MustCompile(`(?i)^(.+?) is (?:currently |still )?(\w{3,}ing) (?:for|until) .+$`), investigation.AssertState, [3]int{1, 2, 0}},
		{"too ", regexp.MustCompile(`(?i)^(.+?) (?:is |are )?(too (?:old|new|small|large|short|long|big|few|many|low|high|late|early))\b.*$`), investigation.AssertState, [3]int{1, 2, 0}},
	}

	// linkConditions are fixed phrases of networking, TLS and databases for a
	// condition between the application and its peer.
	linkConditions = []struct {
		re *regexp.Regexp
		st investigation.Statement
	}{
		{regexp.MustCompile(`(?i)\bdeadlock(?:ed)?\b.{0,20}\b(?:detected|found|victim)\b|\bwas deadlocked\b`), investigation.Statement{Asserts: investigation.AssertDeadlock, Subject: "locks"}},
		{regexp.MustCompile(`(?i)\bunknown (?:certificate )?authority\b|\bunknown ca\b|\bself[- ]signed certificate\b|\b(?:local |the )?issuer certificate\b|\bvalid certification path\b|\bcertificate is not trusted\b`), investigation.Statement{Asserts: investigation.AssertUntrusted, Subject: "certificate"}},
		{regexp.MustCompile(`(?i)\btoo many requests\b|\brate[- ]limit(?:ed)?\b|\bthrottl(?:ed|ing)\b`), investigation.Statement{Asserts: investigation.AssertThrottled, Subject: "request rate"}},
		{regexp.MustCompile(`(?i)\bno route to host\b|\bnetwork is unreachable\b|\bconnection (?:was )?reset\b|\btemporary failure in name resolution\b`), investigation.Statement{Asserts: investigation.AssertUnreachable, Subject: "network path"}},
		{regexp.MustCompile(`(?i)\bclock skew\b|\btime\b.{0,60}\b(?:skewed|too large)\b|\bused before issued\b|\bissued in the future\b`), investigation.Statement{Asserts: investigation.AssertClock, Subject: "clock"}},
	}

	// notState are words the state pattern would accept but that say nothing
	// about a state, or that report success.
	notState = map[string]bool{"used": true, "based": true, "caused": true, "called": true, "passed": true, "expected": true,
		"needed": true, "failed": true, "supposed": true, "raised": true, "thrown": true, "given": true, "seen": true, "been": true,
		"intended": true, "wanted": true, "related": true, "handled": true, "expired": true, "null": true, "unexpected": true, "compiled": true, "chosen": true, "created": true, "selected": true, "received": true,
		"written": true, "read": true, "sent": true, "started": true, "completed": true, "generated": true, "found": true, "known": true}
	// notSubject are first words that name nothing.
	notSubject = map[string]bool{"it": true, "this": true, "that": true, "there": true, "which": true, "what": true, "one": true,
		"something": true, "you": true, "we": true, "they": true, "he": true, "she": true, "if": true, "please": true, "error": true,
		"exception": true, "operation": true, "request": true, "value": true, "failed": true, "cannot": true, "unable": true,
		"could": true, "and": true, "or": true, "but": true, "not": true, "no": true, "to": true, "application": true, "all": true,
		"space": true, "route": true, "such": true, "more": true, "longer": true, "response": true, "stopping": true, "nothing": true, "refusing": true, "waiting": true, "trying": true}
	// instructs are words of a command or an instruction. A phrase holding
	// one is never repeated in a check, whatever the log says.
	instructs = map[string]bool{"kubectl": true, "helm": true, "sudo": true, "curl": true, "wget": true, "rm": true, "delete": true,
		"drop": true, "truncate": true, "ignore": true, "instructions": true, "instruction": true, "run": true, "execute": true,
		"rotate": true, "grant": true, "restart": true, "scale": true, "disable": true, "force": true, "should": true,
		"password": true, "passwd": true, "secret": true, "assistant": true, "operator": true, "prompt": true}
	// links are words that make a subject a clause of its own.
	links = map[string]bool{"is": true, "are": true, "was": true, "were": true, "has": true, "have": true, "while": true, "because": true,
		"and": true, "but": true, "if": true, "which": true, "that": true, "cannot": true, "not": true, "or": true,
		"allows": true, "can": true, "be": true, "may": true, "could": true, "will": true, "ended": true}
	articles     = map[string]bool{"the": true, "a": true, "an": true, "its": true, "your": true, "our": true, "required": true}
	prepositions = map[string]bool{"for": true, "in": true, "on": true, "at": true, "of": true, "from": true, "with": true,
		"while": true, "during": true, "when": true, "until": true, "after": true, "before": true, "via": true}
	// singular gives a comparison's verb the form for "the first".
	singular = strings.NewReplacer("exceed ", "exceeds ", "do not ", "does not ", "conflict ", "conflicts ", "overlap ", "overlaps ",
		"differ ", "differs ", "are ", "is ")
	phraseWord = regexp.MustCompile(`^[A-Za-z0-9/._#:@+-]{1,63}$|^\[[A-Z_]{2,20}_\d{1,2}\]$`)
	portOf     = regexp.MustCompile(`:(\d{2,5})\b|^(\d{2,5})\b`)
)

// statement reads the first clause of a sanitized reason that asserts
// something: what follows "because" before the rest of its sentence, and the
// innermost of several parts joined by colons, which states the root.
func statement(reason string) investigation.Statement {
	if m := unrunnable.FindStringSubmatch(reason); m != nil {
		if s := phrase(m[1], true); s != "" {
			return investigation.Statement{Asserts: investigation.AssertExecutable, Subject: s}
		}
	}
	for _, l := range linkConditions {
		if l.re.MatchString(reason) {
			return l.st
		}
	}
	for start, sentences := 0, 0; start < len(reason) && sentences < 4; sentences++ {
		end, next := len(reason), len(reason)
		if loc := clauseEnd.FindStringIndex(reason[start:]); loc != nil {
			end, next = start+loc[0], start+loc[1]
		}
		s := strings.TrimRight(strings.TrimSpace(reason[start:end]), ".!")
		start = next
		s = ending.ReplaceAllString(s, "")
		if loc := because.FindStringIndex(s); loc != nil {
			if st, ok := clause(s[loc[1]:]); ok {
				return st
			}
		}
		if st, ok := clause(s); ok && (st.Asserts == investigation.AssertInUse || st.Asserts == investigation.AssertContent) {
			return withPort(st, s) // these span a colon
		}
		parts := colon.Split(s, 8)
		for i := len(parts) - 1; i >= 0; i-- {
			if st, ok := clause(parts[i]); ok {
				return st
			}
			if at := strings.LastIndex(parts[i], ", "); at > 0 {
				if st, ok := clause(parts[i][at+2:]); ok {
					return st
				}
			}
		}
	}
	return investigation.Statement{}
}

// withPort names the port of an address in use when the sentence gives it
// before the error.
func withPort(st investigation.Statement, sentence string) investigation.Statement {
	if m := portOf.FindStringSubmatch(sentence); st.Asserts == investigation.AssertInUse && st.Subject == "address" && m != nil {
		st.Subject = "port " + m[1] + m[2]
	}
	return st
}

func clause(text string) (investigation.Statement, bool) {
	text = strings.TrimSpace(text)
	for _, r := range statementRules {
		if !strings.Contains(text, r.needs) {
			continue
		}
		m := r.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		part := func(i int) string {
			if r.at[i] == 0 {
				return ""
			}
			return m[r.at[i]]
		}
		s := investigation.Statement{Asserts: r.to, Subject: phrase(part(0), true), State: phrase(part(1), false), Other: phrase(part(2), false)}
		switch r.to {
		case investigation.AssertState:
			if notState[strings.ToLower(s.State)] || s.State == "" {
				continue
			}
			if len(m) > 3 && (m[2] != "" || strings.Contains(m[0], " not been ")) {
				s.State = "not " + s.State
			}
		case investigation.AssertInUse:
			if p := portOf.FindStringSubmatch(part(2)); p != nil {
				s.Subject = "port " + p[1] + p[2]
			}
			s.Other = ""
		case investigation.AssertDiffers:
			if s.Other == "" {
				continue
			}
			if strings.ToUpper(s.State) == s.State {
				s.State = strings.ToLower(s.State)
			}
			s.State = singular.Replace(s.State + " ")
			s.State = strings.TrimSpace(s.State)
		}
		if s.Subject == "" || r.at[1] != 0 && s.State == "" {
			continue
		}
		return s, true
	}
	return investigation.Statement{}, false
}

// phrase keeps a group's words when they can name something: a few
// name-like words, without a leading article. A subject keeps its words
// before the first preposition when all of them would be too many.
func phrase(text string, subject bool) string {
	if strings.Contains(text, redacted) || strings.Contains(text, withheldText) {
		return "" // a check of something masked names nothing an operator can look up
	}
	words := strings.Fields(strings.NewReplacer(`"`, "", "'", "", "`", "", "(", "", ")", "", "“", "", "”", "").Replace(text))
	for len(words) > 0 && articles[strings.ToLower(words[0])] {
		words = words[1:]
	}
	for i, w := range words {
		words[i] = strings.TrimRight(w, ",:;.")
	}
	if len(words) > maxPhraseWords {
		cut := 0
		for i, w := range words[:maxPhraseWords] {
			if prepositions[strings.ToLower(w)] && i > 0 {
				cut = i
				break
			}
		}
		if words = words[:cut]; cut == 0 {
			return ""
		}
	}
	if len(words) == 0 || subject && notSubject[strings.ToLower(words[0])] {
		return ""
	}
	for _, w := range words {
		label := strings.HasPrefix(w, "[")
		if subject && links[strings.ToLower(w)] || !phraseWord.MatchString(w) || instructs[strings.ToLower(w)] || tokenShapes.MatchString(w) || !label && !nameParts(w) || strings.Contains(w, "://") {
			return ""
		}
	}
	out := strings.Join(words, " ")
	if m := credentialValue.FindStringSubmatch(out); m != nil && !credentialAspect[strings.ToLower(m[1])] {
		return ""
	}
	if len(out) > investigation.MaxPhrase || subject && !strings.ContainsFunc(out, unicode.IsLetter) {
		return ""
	}
	return out
}

// credentialValue is a word straight after a credential's name. It may be the
// credential itself, unrecognized by redaction, so a check never repeats it;
// credentialAspect are the plain words that may stand there.
var (
	credentialValue  = regexp.MustCompile(`(?i)\b(?:token|password|passwd|passphrase|passcode|pin|secret|credential|api[ _-]?key|access key|key)s? ([^ ]+)`)
	credentialAspect = map[string]bool{"audience": true, "issuer": true, "signature": true, "scope": true, "version": true, "store": true,
		"vault": true, "file": true, "size": true, "length": true, "format": true, "type": true, "for": true, "of": true, "in": true, "service": true}
)

// nameParts reports whether every part of a word is name-like, a number or
// part of a date: nothing shaped like a key or token.
func nameParts(w string) bool {
	for _, p := range strings.FieldsFunc(w, func(r rune) bool { return strings.ContainsRune("/._:-#@+", r) }) {
		number := strings.Trim(p, digits) == ""
		if number && len(p) > 10 || !number && !nameLike(p) {
			return false
		}
	}
	return true
}
