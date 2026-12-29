package logsignal

import (
	"regexp"
	"strings"
)

// Credentials a command takes by position. Unlike a labelled value such an
// argument ends with its word, so what follows says how the command went.

var (
	authCommand = regexp.MustCompile(`(?:^|[\s"'\x60\[(:>])AUTH["']?[\s,]+|\b(?i:command|cmd)\b\W{1,4}(?i:auth)\s+`)
	// clientOption is the password option of an interactive client.
	clientOption = regexp.MustCompile(`\b[\w.]+-cli\b[^|;]*?\s(?:-a|--pass)[\s=]+`)
	argument     = regexp.MustCompile(`^(?:"[^"]*"|'[^']*'|[^\s"',;)\]]+)`)
	argumentGap  = regexp.MustCompile(`^[\s,]+`)
	// mechanism precedes the credential in mail and similar protocols.
	mechanism = regexp.MustCompile(`(?i)^(?:plain|login|external|xoauth2|oauthbearer|(?:scram|cram|digest)-\S+)$`)
	// afterCommand are words with which a sentence about the command goes
	// on, besides those of afterCredential.
	afterCommand = regexp.MustCompile(`(?i)^(?:extensions?|support|supported|handshake|phase|step|stage|state|status|code|challenge|response|session|module|plugin|header|enabled|on|at|to|in|by|of|before|after|during|when|while|as|a|an|this|that|it|will|would|returned|got|received|sent|succeeded|ok|per|via)$`)
)

// commandCredentials finds the arguments of a command that are a user's
// credential: of AUTH up to two, since a user may come first.
func commandCredentials(text string) []Span {
	var out []Span
	if containsAny(text, "AUTH", "auth") {
		for _, loc := range authCommand.FindAllStringIndex(text, maxValues) {
			at := loc[1]
			for n := 0; n < 2; {
				from, to, next := argumentAt(text, at)
				word := text[from:to]
				if from == to || word[0] == '<' || word[0] == '[' {
					break
				}
				if from == at && mechanism.MatchString(word) {
					at = next
					continue
				}
				if from == at && (afterCommand.MatchString(word) || afterCredential.MatchString(word)) {
					break // unquoted, so the sentence goes on
				}
				out = append(out, Span{From: from, To: to, Text: redacted})
				at, n = next, n+1
			}
		}
	}
	if strings.Contains(text, "-cli") {
		for _, loc := range clientOption.FindAllStringIndex(text, maxValues) {
			if from, to, _ := argumentAt(text, loc[1]); from < to && text[from] != '[' && text[from] != '-' {
				out = append(out, Span{From: from, To: to, Text: redacted})
			}
		}
	}
	return out
}

// argumentAt is the argument that starts at a position, without its quotes
// and the mark that ends a sentence, and where the next one starts.
func argumentAt(text string, at int) (from, to, next int) {
	word := argument.FindString(text[at:])
	next = at + len(word)
	next += len(argumentGap.FindString(text[next:]))
	from, to = at, at+len(word)
	if len(word) > 1 && isQuote(word) {
		return from + 1, to - 1, next
	}
	return from, from + len(strings.TrimRight(word, ".:")), next
}
