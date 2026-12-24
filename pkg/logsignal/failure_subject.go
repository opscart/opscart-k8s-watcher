package logsignal

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What a reason is about, when its sentence is none of the forms statement
// reads: two values it sets against each other, or the one record, setting or
// object it names. Either gives the next check something to look up; without
// one the check stays general.

const maxFactWords = 14

var (
	// sides separates two facts stated in one sentence.
	sides = regexp.MustCompile(`(?:,|;)? (?:but|while|whereas|and) (?:only )?|[,;] `)
	// namedRecord is a noun, with up to two words before it, and the name or
	// number that tells one such thing from another.
	namedRecord = regexp.MustCompile(`(?:^|[\s(\[«])((?:[A-Za-z][a-z-]+ ){0,2}[A-Za-z]{3,})[ =:]{1,2}(?:["'«\[](-{0,2}[A-Za-z0-9][\w ./:@-]{1,40}?)["'»\]]|([A-Za-z]{0,12}[/_-]?\d[\w/-]*|[A-Z][A-Z0-9]{2,}(?:[_-][A-Z0-9]+)*|[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)+)|([a-z0-9]+(?:-[a-z0-9]+)+))(?:[\s,.;:)…]|$)`)
	settingName = regexp.MustCompile(`\b(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z][a-z0-9-]*(?:[._][a-z][a-z0-9_-]*){1,5})\b`)
	sharedFile  = regexp.MustCompile(`\b[\w+-]+\.so(?:\.\d+)*\b`)
	placeholder = regexp.MustCompile(` ?<[A-Z][A-Z_]*>`) // of a usage text
	verbs       = map[string]bool{"open": true, "read": true, "load": true, "write": true, "find": true, "get": true, "parse": true,
		"use": true, "call": true, "create": true, "start": true, "send": true, "fetch": true, "process": true, "asks": true, "has": true}
	// notNoun are words that stand before a value without naming its kind.
	notNoun = map[string]bool{"over": true, "above": true, "below": true, "under": true, "after": true, "only": true, "about": true,
		"than": true, "between": true, "line": true, "code": true, "status": true, "error": true, "exit": true, "attempt": true,
		"attempts": true, "try": true, "retry": true, "needs": true, "holds": true, "reads": true, "lists": true, "promises": true,
		"says": true, "got": true, "expected": true, "received": true, "wants": true, "asks": true, "refers": true, "claim": true,
		"does": true, "did": true, "gives": true, "ends": true, "starts": true, "took": true, "all": true, "every": true, "last": true,
		"per": true, "tried": true, "allocate": true, "exceed": true, "exceeds": true, "exceeded": true, "limit": true, "version": true,
		"port": true, "pid": true, "worker": true, "least": true, "most": true, "until": true, "since": true, "calling": true, "http": true, "data": true, "vertex": true}
)

// reasonSubject reads what reason is about, clause by clause, innermost first.
func reasonSubject(reason string) investigation.Statement {
	sentences := clauseEnd.Split(placeholder.ReplaceAllString(reason, ""), 5)
	// What states the problem goes before what only leads up to it.
	slices.SortStableFunc(sentences, func(a, b string) int {
		switch p, q := statesClosing(a), statesClosing(b); {
		case p == q:
			return 0
		case p:
			return -1
		}
		return 1
	})
	for _, s := range sentences {
		if st, ok := conflict(s); ok {
			return st
		}
	}
	for _, s := range sentences {
		if loc := because.FindStringIndex(s); loc != nil {
			if st, ok := fact(s[loc[1]:]); ok {
				return st
			}
		}
		parts := colon.Split(s, 8)
		for i := len(parts) - 1; i >= 0; i-- {
			if st, ok := fact(parts[i]); ok {
				return st
			}
		}
		if st, ok := fact(s); ok {
			return st
		}
	}
	return investigation.Statement{}
}

// conflict reads two facts that one sentence sets against each other, each
// with a value: "the segments add up to 31m but the slot is 28m".
func conflict(sentence string) (investigation.Statement, bool) {
	sentence = sentence[strings.LastIndex(sentence, ": ")+1:]
	loc := sides.FindStringIndex(sentence)
	if loc == nil {
		return investigation.Statement{}, false
	}
	a, b := sentence[:loc[0]], sentence[loc[1]:]
	numbered := func(t string) bool { return strings.ContainsAny(t, digits) }
	if !numbered(a) || !numbered(b) || len(strings.Fields(b)) < 3 || sides.MatchString(b) {
		return investigation.Statement{}, false
	}
	st := investigation.Statement{Asserts: investigation.AssertConflict, Subject: factPhrase(a), Other: factPhrase(b)}
	return st, st.Subject != "" && st.Other != ""
}

func fact(text string) (investigation.Statement, bool) {
	name := ""
	found := namedRecord.FindAllStringSubmatch(text, 6)
	// A quoted name says more than a number.
	slices.SortStableFunc(found, func(a, b []string) int { return min(len(b[2]), 1) - min(len(a[2]), 1) })
	for _, m := range found {
		words := strings.Fields(m[1])
		from := len(words)
		for from > 0 {
			w := strings.ToLower(words[from-1])
			if len(w) < 3 || notNoun[w] || links[w] || prepositions[w] || articles[w] || notSubject[w] || instructs[w] || notState[w] || closingProblem.MatchString(w) || problem.MatchString(w) {
				break
			}
			from--
		}
		if len(words)-from > 1 && (strings.HasSuffix(words[from], "ed") || verbs[strings.ToLower(words[from])]) {
			from++ // "signed certificate 7": what was done to it is not its name
		}
		if from == len(words) || m[4] != "" && !strings.Contains(m[0], ":") && !strings.Contains(m[0], "=") {
			continue
		}
		if name = factPhrase(strings.Join(words[from:], " ") + " " + m[2] + m[3] + m[4]); name != "" {
			break
		}
	}
	if s := settingName.FindString(text); s != "" && !strings.Contains(text, "["+s) && !strings.Contains(s, "()") && !codeFile.MatchString(s) && !hostName.MatchString(s) && !errorLike(s) {
		if s = factPhrase(s); s != "" {
			name = s
		}
	}
	if name == "" {
		return investigation.Statement{}, false
	}
	return investigation.Statement{Asserts: investigation.AssertFact, Subject: name, State: factPhrase(text)}, true
}

// factPhrase keeps a clause that is made of name-like words: like phrase,
// but a whole sentence rather than a name.
func factPhrase(text string) string {
	words := strings.Fields(strings.NewReplacer(`"`, "", "'", "", "`", "", "(", "", ")", "", "«", "", "»", "", "[", "", "]", "").Replace(text))
	if len(words) == 0 || len(words) > maxFactWords || strings.Contains(text, "REDACTED") || strings.Contains(text, "WITHHELD") {
		return ""
	}
	for i, w := range words {
		w = strings.TrimRight(w, ",:;.")
		if w != "" && (!phraseWord.MatchString(strings.TrimLeft(w, "-")) || instructs[strings.ToLower(w)] && (i == 0 || w != "run") || tokenShapes.MatchString(w) || !nameParts(w) || strings.Contains(w, "://")) {
			return ""
		}
		words[i] = strings.TrimRight(words[i], ":;")
	}
	if last := strings.ToLower(words[len(words)-1]); prepositions[last] || last == "by" || last == "to" {
		return "" // cut off by a value that is not repeated
	}
	out := strings.TrimRight(strings.Join(words, " "), ",. ")
	if m := credentialValue.FindStringSubmatch(out); m != nil && !credentialAspect[strings.ToLower(m[1])] {
		return ""
	}
	if len(out) > investigation.MaxPhrase || !strings.ContainsFunc(out, unicode.IsLetter) {
		return ""
	}
	return out
}
