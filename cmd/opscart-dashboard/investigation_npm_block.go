package main

import (
	"regexp"
	"strings"
)

// npm prints one error as many prefixed lines, most of which only repeat the
// command or point to a log file. A run of them is one block. Of its lines
// the ones that say what went wrong are kept; when there is none, npm merely
// reports how the script it started ended.

const maxNPMLines = 60 // of one run that are read

// npmLine is a line of npm's own error output.
var npmLine = regexp.MustCompile(`^npm (?:ERR!|error)(?:\s+(.*))?$`)

var (
	// npmOutcome says how the script or command npm started ended.
	npmOutcome = regexp.MustCompile(`(?i)^(?:code (?:ELIFECYCLE|\d+)$|errno \d+$|exit status \d+|command (?:failed|sh -c)|lifecycle script .* failed|failed at the .* script|.+@\S+ [\w:-]+: .+$)`)
	// npmChatter is help, locations and what a coded line repeats.
	npmChatter  = regexp.MustCompile("(?i)^(?:$|a complete log|this is probably not|there is likely|(?:/|[a-z]:\\\\)\\S*$|(?:path|cwd|location|workspace|signal|command|syscall|dest|file|node|npm|errno|workspaces?|did you mean|to see a list|tell the author|you can get|if you|this is related|this command|npm (?:run|help|install)|run `?npm|in most cases|and must|or |with |argv|system|npm-debug|please include|\\s*npm owner)\\b)")
	npmCodeWord = regexp.MustCompile(`^(?:[a-z]+|E?\d{3}) `)
	npmCode     = regexp.MustCompile(`^code ([A-Z][A-Z0-9_]+)$`)
)

// npmLines are a run of npm's error lines and where they stand.
type npmLines struct {
	text []string
	at   []int
}

func (n *npmLines) add(text string, line int) {
	if len(n.text) < maxNPMLines {
		n.text, n.at = append(n.text, text), append(n.at, line)
	}
}

// settle makes the most telling lines the block's header and causes. It
// reports whether any says more than how npm's child ended.
func (n *npmLines) settle(b *openBlock) bool {
	var telling, outcome []int
	for i, text := range n.text {
		body := strings.TrimSpace(npmLine.FindStringSubmatch(text)[1])
		if _, rest, coded := strings.Cut(body, " "); coded && npmChatter.MatchString(rest) && npmCodeWord.MatchString(body) {
			continue // "enoent This is related to npm not being able to find a file."
		}
		switch {
		case npmOutcome.MatchString(body):
			outcome = append(outcome, i)
		case npmChatter.MatchString(body):
		default:
			telling = append(telling, i)
		}
	}
	codeOnly := len(telling) == 1 && npmCode.MatchString(strings.TrimSpace(npmLine.FindStringSubmatch(n.text[telling[0]])[1]))
	explains := len(telling) > 0
	switch {
	case codeOnly:
		telling = append(telling, outcome...)
	case !explains && len(outcome) > 0:
		telling = outcome[len(outcome)-1:] // the last says how it ended
	}
	if len(telling) == 0 {
		telling = []int{0}
	}
	telling = telling[:min(len(telling), maxBlockLines)]
	b.header, b.start = n.text[telling[0]], n.at[telling[0]]
	for _, i := range telling[1:] {
		b.addCause(n.text[i], n.at[i])
	}
	b.omitted = b.end - n.at[0] + 1 - len(telling)
	return explains
}
