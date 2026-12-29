package aianalysis

import (
	"regexp"
	"slices"
	"strings"
)

// The disclosure policy may send part of an identifier beside its alias:
// dev*** [USER-1] or 10.111.x.x [IP-1]. An answer must not change what such
// a pair says, since the operator reads it as evidence.

const (
	partialForm = `[a-z][\w-]{0,31}\*{2,}|\d{1,3}(?:\.(?:\d{1,3}|x)){2}\.x\b`
	aliasForm   = `\[(?:user|ip)[-_][a-z0-9]+\]`
)

var (
	// emphasis is Markdown's, which also uses asterisks.
	emphasis    = regexp.MustCompile(`(^|[\s("'])\*\*([^\s*](?:[^*]*[^\s*])?)\*\*`)
	partialText = regexp.MustCompile(partialForm)
	// partialPair is a partial identifier and the alias the text gives it,
	// before or, in brackets, after it.
	partialPair = regexp.MustCompile(`(` + partialForm + `)["'\x60]?[\s(:=]{0,3}(` + aliasForm + `)`)
	pairAfter   = regexp.MustCompile(`(` + aliasForm + `)["'\x60]?\s*[(=]\s*["'\x60]?(` + partialForm + `)`)
)

// misnames reports a partial identifier that the request does not hold, or
// one given to another alias than the request gives it.
func (k knownText) misnames(text string) bool {
	text = emphasis.ReplaceAllString(strings.ToLower(text), "$1$2")
	partials := partialText.FindAllString(text, -1)
	if partials == nil {
		return false
	}
	sent := partialPair.FindAllStringSubmatch(k.text, -1)
	for _, partial := range partials {
		if !slices.ContainsFunc(sent, func(m []string) bool { return m[1] == partial }) {
			return true
		}
	}
	unsent := func(partial, alias string) bool {
		return !slices.ContainsFunc(sent, func(m []string) bool { return m[1] == partial && m[2] == alias })
	}
	for _, m := range partialPair.FindAllStringSubmatch(text, -1) {
		if unsent(m[1], m[2]) {
			return true
		}
	}
	for _, m := range pairAfter.FindAllStringSubmatch(text, -1) {
		if unsent(m[2], m[1]) {
			return true
		}
	}
	return false
}
