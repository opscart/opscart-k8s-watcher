package aianalysis

import (
	"regexp"
	"slices"
	"strings"
)

// Authorization of a proposed action, clause by clause. An action is shown
// only as far as every clause is known to read something: it starts with an
// inspection verb, continues one with a thing or a condition, or forbids a
// change. A word that starts a clause and is none of these is taken for an
// order, whatever the verb, so a change needs no entry in a list to be
// withheld. The lists of changes in decision_safety.go remain as a second
// gate, for changes worded as nouns or put in the passive.

const inspectionVerbs = `(?:check|verify|confirm|inspect|review|compare|identify|determine|find|examine|look|read|list|query|test|see|investigate|trace|establish|validate|ask|measure|locate|observe|monitor|watch|correlate|assess|analy[sz]e|evaluate|cross-check|double-check|consult|note|search|count|track|consider|(?:start|begin) (?:at|with|from|by)|focus on)`

var (
	inspectsFirst = regexp.MustCompile(`(?i)^` + inspectionVerbs + `\b`)
	inspecting    = regexp.MustCompile(`(?i)^(?:checking|verifying|confirming|inspecting|reviewing|comparing|identifying|determining|finding|examining|looking|reading|listing|querying|testing|seeing|investigating|tracing|establishing|validating|asking|measuring|locating|observing|monitoring|watching|correlating|assessing|analy[sz]ing|evaluating|searching|counting|tracking|using|knowing)$`)

	clauseBreak = regexp.MustCompile(`(?i)["')]?[.;!?]["')]?\s+|\s*[;—–\n]\s*|\s+-\s+|:\s+|,?\s+(?:and|or|but|then)\s+|,\s+`)
	clauseLead  = regexp.MustCompile(`(?i)^(?:(?:and|or|but|so|then|also|next|finally|first|second|immediately|please|simply|just|afterwards?|otherwise|if so|if not|if necessary|if needed|manually|carefully|quickly|now|still|currently|actually)\b,?\s+)+`)
	// subordinate starts a clause that states a condition or a question, or
	// continues what precedes it.
	subordinate = regexp.MustCompile(`(?i)^(?:if|when|whenever|while|once|whether|which|what|who|whom|whose|where|why|how|that|because|since|as|than|unless|until|in|on|at|for|from|of|with|within|without|between|against|during|under|over|per|including|such|rather|e\.g|i\.e|not|no|by|to|via|through|after|before|given|based|using|named|called|like|along|inside|across|indicating|showing|suggesting|meaning|especially)\b`)
	thingFirst  = regexp.MustCompile("(?i)^(?:the|a|an|its|their|this|that|these|those|any|all|each|every|both|either|neither|one|two|three|it|they|he|she|there|another|other|some|our|your)\\b|^(?:\\d|[\"'`‘“(\\[/])")
	forbids     = regexp.MustCompile(`(?i)^(?:do not|don't|never|avoid|refrain from|without)\s+(\w+)`)
	halfhearted = regexp.MustCompile(`(?i)^(?:forget|hesitate|fail|delay|wait|bother|skip|neglect|omit|worry|just|only)$`)
	objectNext  = regexp.MustCompile("(?i)^[\\w-]+\\s+(?:up|out|down|off|away|rid|back|over)?\\s*(?:(?:the|a|an|its|their|this|that|these|those|any|all|each|every|it|them|everything|your|our)\\b|[\"'`‘“])")
	firstWord   = regexp.MustCompile(`^[A-Za-z][\w'-]*`)
	// staying are verbs of a thing that is or stays as it is.
	staying = regexp.MustCompile(`(?i)^(?:persist|remain|occur|appear|exist|differ|match|agree|continue|\w+ed)$`)
	// thirdPerson says what something does, which orders nothing.
	thirdPerson = regexp.MustCompile(`(?i)^\w{2,}[^s]s$`)
	nounEnding  = regexp.MustCompile(`(?i)(?:ity|ness|ance|ence|ings)$`)

	// doing is what an action says to do by other means than its main verb.
	doing = regexp.MustCompile(`(?i)\b(?:by|via|through|after|try|consider|recommend|suggest|start by|begin by|followed by|instead of just|when)\s+(?:first\s+|simply\s+|then\s+)?(\w+ing)\b`)
	// purpose is an infinitive; ability precedes one that tells what
	// something can do, not what the operator should.
	purpose = regexp.MustCompile(`(?i)(\w+)?\s+to\s+(?:\w+ly\s+)?(\w+)\b`)
	ability = regexp.MustCompile(`(?i)^(?:permission|permissions|able|unable|allowed|permitted|authori[sz]ed|fail|fails|failed|failing|trying|tried|tries|attempt|attempts|attempted|attempting|need|needs|needed|used|configured|expected|required|supposed|intended|meant|ready|time|continues?|starts?|started|begins?|refus\w+|unwilling|connection|access|requests?|calls?|response|due|prior|according|related|leads?|led|respect|when|how|what|where|which|whether)$`)
	// asksTo has someone or something else act.
	asksTo = regexp.MustCompile(`(?i)\b(?:ask|have|get|tell|let|instruct|request|direct|advise|notify)\b[^,.;]*?\bto\s+(\w+)`)
	// asserted is a change stated as already made or to be made, outside a
	// question about it.
	asserted    = regexp.MustCompile(`(?i)\b(?:should|must|needs? to|ha(?:s|ve) to|ought to) (?:first |then )?be (\w+)|\bneeds? (\w+ing)\b|\b(?:is|are|was|were|gets?|has been|have been) (?:successfully |completely |fully |now |properly |correctly )*(\w+(?:ed|en|pt|ut))\b`)
	asksOf      = regexp.MustCompile(`(?i)\b(?:whether|if|which|what|who|when|why|how|where)\b`)
	conditional = regexp.MustCompile(`(?i)\b(?:whether|if)\b`)
	changed     = regexp.MustCompile(`(?i)^(?:delet|remov|restart|wip|purg|eras|drop|empt|clear|format|kill|terminat|discard|nuk|recreat|redeploy|rotat|renew|replac|updat|chang|modif|increas|rais|reduc|decreas|lower|scal|patch|disabl|enabl|grant|revok|reset|flush|overwrit|truncat|evict|drain|stopp|cancel|unlock|restor|appl|install|upgrad|downgrad|bypass|reboot|reload)`)

	codeSpan = regexp.MustCompile("`([^`]+)`")
	shellish = regexp.MustCompile(`(?:^|\s)--?[a-zA-Z]|&&|\|\||\s\|\s|\$\(|>\s*/|;\s*\w+\s+-`)
)

// diagnosticNouns may start a coordinated thing without a determiner: "the
// name and version", "logs and events".
var diagnosticNouns = wordSet(`access address age application argument arguments audience authentication authorization availability bean
 behavior business capacity certificate client clock cluster code command condition configuration connection connectivity container content
 context cpu credential current data database date deadline dependency deployment destination disk duration endpoint environment error
 entry event exception exit expected expiry failure field file firewall format free health history host hostname identity image input intended issuer
 key label latency lease level library limit line listener location lock log mapping memory message metadata method module mount name namespace network
 node object operation option owner package parameter path payload permission period permissions phase pod policy port previous probe process producer property protocol
 quota rate readiness reason region replica request resource response restart result role route runtime schedule schema scope selector
 server service session setting signature size source space stack startup state status storage subject tag target template tenant termination
 throughput time timeout timestamp timing token topic traffic type usage used user validity value variable version volume window workload`)

func wordSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(s) {
		out[w] = true
	}
	return out
}

// authorized returns how much of an action is known to only read, and false
// when a part of it is not. An action that contains no inspection at all is
// not authorized.
func (k knownText) authorized(action string) (string, bool) {
	return k.readOnly(action, true)
}

// statementOnly reports that a recovery check or an open question orders
// nothing but an inspection: it may describe what will be observed.
func (k knownText) statementOnly(text string) bool {
	_, ok := k.readOnly(text, false)
	return ok
}

func (k knownText) readOnly(text string, directive bool) (string, bool) {
	inspected, start := false, 0
	for start < len(text) {
		end, next := len(text), len(text)
		if loc := clauseBreak.FindStringIndex(text[start:]); loc != nil {
			end, next = start+loc[0], start+loc[1]
		}
		clause := strings.TrimSpace(clauseLead.ReplaceAllString(text[start:end], ""))
		if clause != "" {
			reads, ok := k.clauseReads(clause, inspected, directive)
			inspected = inspected || reads
			if !ok {
				return strings.TrimRight(text[:start], " ,;:.-–—\n"), false
			}
		}
		start = next
	}
	return text, inspected || !directive
}

// clauseReads reports whether a clause is an inspection itself, and whether
// it is authorized. inspected is true once an inspection governs the text;
// a text that is no directive may also state what is observed.
func (k knownText) clauseReads(clause string, inspected, directive bool) (reads, ok bool) {
	word := strings.ToLower(firstWord.FindString(clause))
	switch m := forbids.FindStringSubmatch(clause); {
	case m != nil:
		return false, !halfhearted.MatchString(m[1])
	case inspectsFirst.MatchString(clause):
		reads = true
	case subordinate.MatchString(clause):
	case thingFirst.MatchString(clause), word == "":
		if directive && !inspected {
			return false, false
		}
	case thirdPerson.MatchString(word):
	case objectNext.MatchString(clause), changed.MatchString(word) && !strings.HasSuffix(word, "ed"), directive && (!inspected || !k.namesThing(word)):
		return false, false
	}
	return reads, k.changesNothing(clause)
}

// namesThing reports a word that is known to name a thing here: evidence
// supplies it, or it is a noun of diagnosis.
func (k knownText) namesThing(word string) bool {
	return diagnosticNouns[word] || diagnosticNouns[strings.TrimSuffix(word, "s")] || nounEnding.MatchString(word) || staying.MatchString(word) ||
		strings.ContainsAny(word, "-_0123456789") || slices.Contains(evidenceWord.FindAllString(k.text, -1), word)
}

var evidenceWord = regexp.MustCompile(`[a-z][\w'-]*`)

// changesNothing looks inside an authorized clause for a change it proposes
// by other means: a gerund, a purpose, a third party or a passive.
func (k knownText) changesNothing(clause string) bool {
	for _, m := range doing.FindAllStringSubmatch(clause, -1) {
		if w := strings.ToLower(m[1]); !inspecting.MatchString(w) && (changed.MatchString(w) || !strings.Contains(k.text, w)) && !strings.HasPrefix(strings.ToLower(m[0]), "when") {
			return false
		}
	}
	for _, m := range asksTo.FindAllStringSubmatch(clause, -1) {
		if !inspectsFirst.MatchString(m[1]) && !strings.EqualFold(m[1], "be") {
			return false
		}
	}
	for _, m := range purpose.FindAllStringSubmatch(clause, -1) {
		if (changed.MatchString(m[2]) || anyChange.MatchString(m[2])) && !ability.MatchString(m[1]) {
			return false
		}
	}
	for _, loc := range asserted.FindAllStringSubmatchIndex(clause, -1) {
		order := loc[6] < 0 // "must be restarted", "needs clearing"
		if asksOf.MatchString(clause[:loc[0]]) && !order || conditional.MatchString(clause[:loc[0]]) {
			continue
		}
		for g := 2; g < len(loc); g += 2 {
			if loc[g] < 0 {
				continue
			}
			w := strings.ToLower(clause[loc[g]:loc[g+1]])
			if changed.MatchString(w) && (order || !strings.Contains(k.text, w)) {
				return false
			}
		}
	}
	for _, m := range codeSpan.FindAllStringSubmatch(clause, -1) {
		if strings.Contains(m[1], " ") && !strings.Contains(k.text, strings.ToLower(m[1])) {
			return false
		}
	}
	return !shellish.MatchString(clause)
}
