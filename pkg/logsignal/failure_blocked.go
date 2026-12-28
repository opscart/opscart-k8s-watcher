package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Work that waits. A failure to obtain something the application needs before
// it can go on, such as a connection from its own pool, a lock or a permit,
// stops the work that asked for it. Its report shows that: it says what is
// waiting, or that an acquisition ran out of time or supply. A failure to hand
// something on, whatever it is, shows no such thing. Neither what is acquired
// nor from what plays a part.

var (
	// waiters counts work that waits: "waiting=24", "24 threads waiting".
	waiters = regexp.MustCompile(`\bwait(?:ing|ers)\s*[=:]\s*[1-9]|\b[1-9]\d* (?:[a-z]+ ){0,2}(?:is |are )?waiting\b`)
	// acquiring are operations whose caller cannot go on without the result.
	acquiring = map[string]bool{"acquire": true, "obtain": true, "allocate": true, "lease": true, "lock": true}
	// scarce is what a report says ran out: things a process shares out among
	// its own work.
	scarce = regexp.MustCompile(`\b(connection|session|permit|thread|worker|lock|lease|slot|buffer)s? (?:is|are|was|were) (?:not available|unavailable|exhausted)\b`)
)

// awaited is what the work of a blocked failure waits for, if its report
// says so.
func (f failure) awaited() string {
	if _, object, _ := strings.Cut(f.operation, "_"); scarce.MatchString(strings.ToLower(object) + " is unavailable") {
		return strings.ToLower(object)
	}
	if m := scarce.FindStringSubmatch(strings.ToLower(f.selected)); m != nil {
		return m[1]
	}
	return ""
}

// waits reports whether the report, text in lower case, shows work blocked.
func (f failure) waits(text string) bool {
	if strings.Contains(text, "wait") && waiters.MatchString(text) {
		return true
	}
	verb, _, _ := strings.Cut(f.operation, "_")
	if !acquiring[verb] {
		return false
	}
	switch cond, _ := f.condition(); cond {
	case investigation.ConditionTimedOut, investigation.ConditionExhausted, investigation.ConditionUnavailable:
		return true
	}
	return false
}
