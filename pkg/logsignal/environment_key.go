package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The environment variable a failure report says is missing. Its name is
// read only where the report itself shows that it is one: the runtime's own
// frame for reading the environment, or a message that calls it an
// environment variable. A missing key alone is a key of any map.

const maxVariableName = 64

var (
	// environFrame is the frame in which Python's os module looks up a name
	// in os.environ.
	environFrame = regexp.MustCompile(`^File "(?:<frozen os>|[^"]*/python\d[\d.]*/os\.py)", line \d+, in __getitem__$`)
	lookedUpKey  = regexp.MustCompile(`^['"]([A-Za-z_][A-Za-z0-9_]*)['"]$`)
	// environWords call something a variable of the process environment. A
	// name after "environment" may be a deployment stage ("in environment
	// prod"), so there the words must end the phrase or precede the variable.
	environWords = regexp.MustCompile(`(?i)\benv(?:ironment)?[ _-]?var(?:iable)?s?\b|` +
		`\b(?:(?:from|in) (?:the |your |its )?env(?:ironment)?|env)(?:\s*[.,;:)]|\s*$|\s+['"]?(?-i:[A-Z][A-Z0-9]*_[A-Z0-9_]+))`)
	// variableName is an upper-case name of several words, or a quoted one.
	variableName = regexp.MustCompile("\\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\\b|['\"`][A-Z][A-Z0-9_]+['\"`]")
	notDefined   = regexp.MustCompile(`(?i)\b(?:missing|unset|undefined|required|not (?:set|defined|found|provided|configured|present|specified)|must be (?:set|defined|provided|specified)|is(?:n't| not) set)\b`)
)

// readVariable records the environment variable the failure's messages say
// is missing, when they name exactly one.
func (f *failure) readVariable() {
	if f.variable != "" {
		return
	}
	for _, text := range append([]string{f.message(), f.wrapper}, f.context...) {
		if !environWords.MatchString(text) || !notDefined.MatchString(text) {
			continue
		}
		names := map[string]bool{}
		for _, n := range variableName.FindAllString(text, -1) {
			names[strings.Trim(n, "'\"`")] = true
		}
		if len(names) != 1 {
			continue
		}
		for n := range names {
			if len(n) <= maxVariableName {
				f.variable, f.lookup = n, investigation.LookupStated
			}
		}
		return
	}
}

// environLookup is the name whose lookup in os.environ raised tb.
func (tb traceback) environLookup() (string, bool) {
	m := lookedUpKey.FindStringSubmatch(strings.TrimSpace(tb.msg))
	if !tb.environ || tb.typ != "KeyError" || m == nil || len(m[1]) > maxVariableName {
		return "", false
	}
	return m[1], true
}
