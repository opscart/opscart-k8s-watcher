package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Runtimes that print the exception's type after or before its message in
// their own notation: Ruby's "file:line:in `m': message (Type)" and the
// BEAM's "** (Type) message", which nests inside the exit reports above it.

var (
	rubyRaise = regexp.MustCompile("^(\\S+\\.rb):(\\d+):in [`'][^']*': (.+) \\((?:[A-Z]\\w*::)*([A-Z]\\w*)\\)$")
	beamRaise = regexp.MustCompile(`^\*\* \((?:[A-Za-z]\w*\.)*([A-Z]\w*)\) (.+)$`)
)

func raisedFailure(lines []string) (failure, bool) {
	f := failure{kind: investigation.KindException, uncaught: true, chain: 1}
	found := false
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		if m := rubyRaise.FindStringSubmatch(t); m != nil && !found {
			f.selected, f.exception, found = bound(m[3]), safeType(m[4]), true
			f.file, f.line = sourceFile(m[1], m[2])
		}
		// The deepest one is the exception; those above it report exits.
		if m := beamRaise.FindStringSubmatch(t); m != nil && m[1] != "EXIT" {
			f.selected, f.exception, found = bound(m[2]), safeType(m[1]), true
		}
	}
	f.operation, f.context = operation(f.selected), []string{f.selected}
	return f, found && f.exception != ""
}
