package logsignal

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Failed operations that no record marks as an error: a client that logs
// each failed connection as a warning, or a program that prints what it
// could not do. One warning is routine, and so is any record repeated by a
// timer. What makes a failure of them is what they say: the same operation
// against the same peer keeps failing, and no later record reports it
// working. Work the application does on something else is not recovery.
//
// They are always read. When an error explains the run they are kept as
// evidence and not presented (withOperations).

const (
	maxOperations     = 64   // distinct failed operations one read counts
	maxOperationLines = 1024 // distinct lines one read examines for them
)

var (
	// peerPair and peerPort are a peer's address: "name/10.0.0.1:9092" as a JVM
	// prints one, or a host and port after the word that introduces it.
	peerPair = regexp.MustCompile(`(?:^|[\s"'(@=\[])([a-z0-9][a-z0-9.-]{0,252})/(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b`)
	peerPort = regexp.MustCompile(`\b(?i:to|at|on|with|from|host|server|broker|upstream|endpoint|tcp|lookup)[\s=]+["'(]?([a-z0-9][a-z0-9.-]{0,252}:\d{2,5})\b`)
	// dependencyWord says that an operation concerns another service.
	dependencyWord = regexp.MustCompile(`(?i)\b(?:connect(?:ion|ing)?|reconnect\w*|reach|resolve|dial|upstream|endpoint|broker|request to|calls? to|bootstrap)\b`)
	// passiveConnect is a connection that "could not be established".
	passiveConnect = regexp.MustCompile(`(?i)\bconnection\b.{0,200}\b(?:could ?not|cannot|can't) be (?:re-?)?established\b`)
	// failedState is a peer or connection reported as failed.
	failedState = regexp.MustCompile(`(?i)\b(?:connection|connect|request|call)\b.{0,120}\b(?:failed|lost|timed out)\b|\bunreachable\b`)
	// inbound is a request this application received or a client it refused.
	inbound = regexp.MustCompile(`(?i)\b(?:from|client|remote|peer)\b[\s:=/"']*(?:\d{1,3}\.){3}\d|"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /`)
	// statedFirst is a statement of what failed and why: "failed to open x: reason".
	statedFirst = regexp.MustCompile(`^(?:[\w.-]{1,40}: )?(?i:failed to|unable to|could ?not|couldn't|cannot|can't)\s+(?:[^:]|:\S){2,120}: \S`)
	retrying    = regexp.MustCompile(`(?i)\b(?:retry\w*|will try again|trying again|attempt \d+|next attempt|back(?:ing)? ?off)\b`)
	// working says that a peer or connection works again.
	working = regexp.MustCompile(`\bconnection\b.{0,120}\b(?:re-?)?established\b|\bis (?:now |again )?(?:available|reachable|up|healthy)\b|\bconnected to\b`)
	// contextGroup is a bracketed list of client settings before a message.
	contextGroup = regexp.MustCompile(`^\[[^\]]{1,160}=[^\]]{0,160}\]\s+`)
	peerAddress  = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?`)
	clockTime    = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?`)
	// valueWord is a word that holds a digit: a count, a time or an id.
	valueWord = regexp.MustCompile(`[\w-]*\d[\w-]*`)
	// sharedWord are words about connections in general, which relate nothing.
	sharedWord = map[string]bool{"connection": true, "connections": true, "connect": true, "connecting": true, "request": true,
		"requests": true, "server": true, "client": true, "node": true, "host": true, "port": true, "broker": true, "service": true,
		"endpoint": true, "upstream": true, "available": true, "unavailable": true, "reachable": true, "unreachable": true,
		"refused": true, "timed": true, "timeout": true, "dial": true, "lookup": true, "call": true, "established": true,
		"bootstrap": true, "local": true, "cluster": true, "default": true, "warn": true, "warning": true, "info": true, "level": true,
		"message": true, "status": true, "exceeded": true, "deadline": true, "reach": true, "resolve": true, "http": true, "https": true}
)

// operationFailure is one failed operation being counted.
type operationFailure struct {
	key     string // its wording without values, and its peer
	body    string
	peer    string
	words   map[string]bool
	at      []int // line indexes, in order
	warning bool  // logged as a warning, not without a level
	healed  bool  // a later record says that it works again
}

// operationReader counts failed operations in line order. seen remembers what
// a line said, by its text without its time, so that a line repeated
// thousands of times is read once.
type operationReader struct {
	found []*operationFailure
	open  map[string]*operationFailure // not healed, by key
	seen  map[string]string            // key, empty for a line that states no such failure
	// beyond counts the records not examined, or not counted, for the bounds.
	beyond int
}

// operationFailures reads the failed operations that lines repeat without
// marking them as errors, and for a run that is not healthy one stated once
// with its reason. ending says how the run stands. claim marks their records
// as read. unexamined counts the records beyond the reader's bounds.
func operationFailures(ctx context.Context, lines []logLine, ending Ending, claim bool) (out []failure, unexamined int) {
	if ending == EndingClean {
		return nil, 0 // the run finished its work
	}
	running := ending == EndingUnready || ending == EndingHealthy
	r := operationReader{open: map[string]*operationFailure{}, seen: map[string]string{}}
	for i, l := range lines {
		if ctx.Err() != nil {
			return nil, 0
		}
		if l.claimed || l.cut || l.read || l.text == "" {
			continue
		}
		lower := strings.ToLower(l.text)
		if !running && containsAny(lower, "stop", "shut", "clos", "destroy", "received sig", "exiting") &&
			(shutdownMarker.MatchString(lower) || gracefulShutdown.MatchString(lower)) {
			break // what fails while the application stops is not why it stopped
		}
		if len(r.open) > 0 && containsAny(lower, "connected", "established", "recovered", "restored", "succeeded", "resumed", "successful", "online", " is ") {
			r.relieve(l.text)
		}
		if containsAny(lower, "fail", "unable", "could not", "couldn't", "couldnot", "cannot", "can't", "refused", "unavailable", "timed out", "unreachable", "lost") {
			r.count(i, l.text)
		}
	}
	for _, o := range r.found {
		once := !o.healed && !o.warning && (ending == EndingUnready || ending == EndingStopped) &&
			statedFirst.MatchString(o.body) && !retrying.MatchString(o.body) && messageCondition(o.body) != investigation.ConditionNone
		if len(o.at) >= repeatedShape || once {
			out = append(out, o.failure(lines, claim))
		}
	}
	return out, r.beyond
}

func (r *operationReader) count(i int, raw string) {
	text := raw
	if at := clockTime.FindStringIndex(raw); at != nil {
		text = raw[:at[0]] + raw[at[1]:]
	}
	key, known := r.seen[text]
	if o := r.open[key]; known && (key == "" || o != nil) {
		if o != nil {
			o.at = append(o.at, i)
		}
		return
	}
	if !known && len(r.seen) >= maxOperationLines {
		r.beyond++
		return
	}
	body, level := recordWordsOf(raw)
	if level != severityWarning && level != severityUnknown || !failedOperation(body) {
		r.seen[text] = ""
		return
	}
	o := &operationFailure{body: body, peer: peerOf(body), at: []int{i}, words: map[string]bool{}, warning: level == severityWarning}
	o.key = valueWord.ReplaceAllString(body, "#") + "|" + o.peer + "|" + peerAddress.FindString(body)
	r.seen[text] = o.key
	if same := r.open[o.key]; same != nil {
		same.at = append(same.at, i)
		return
	}
	if len(r.found) >= maxOperations {
		r.beyond++
		return
	}
	for w := range contentWords(body) {
		if !sharedWord[w] {
			o.words[w] = true
		}
	}
	r.open[o.key] = o
	r.found = append(r.found, o)
}

// relieve closes the open failures that a record reports working again: the
// record names their peer or, when either names none, something else they are
// about.
func (r *operationReader) relieve(raw string) {
	body, _ := recordWordsOf(raw)
	lower := strings.ToLower(body)
	if !recoveryText.MatchString(lower) && !working.MatchString(lower) || attempt.MatchString(body) || messageCondition(body) != investigation.ConditionNone {
		return
	}
	peer, words := peerOf(body), contentWords(body)
	for key, o := range r.open {
		related := peer != "" && samePeer(peer, o.peer)
		if peer == "" || o.peer == "" {
			for w := range words {
				related = related || o.words[w]
			}
		}
		if related {
			o.healed = true
			delete(r.open, key)
		}
	}
}

// recordWordsOf is a record's message, without the client settings before
// it, and its level.
func recordWordsOf(raw string) (string, severity) {
	if header, ok := plainHeader(strings.TrimSpace(plain(raw))); ok {
		raw = header
	}
	body, level := outputText(raw)
	return contextGroup.ReplaceAllString(body, ""), level
}

// failedOperation reports a message that says an operation against another
// service failed, and neither that the application goes on without it nor
// that it turned a client away.
func failedOperation(body string) bool {
	text := noProblem.ReplaceAllString(body, " ")
	lower := strings.ToLower(text)
	if carriesOn.MatchString(text) || handledText.MatchString(lower) || simulatedRE.MatchString(lower) || allWell.MatchString(text) || inbound.MatchString(text) {
		return false
	}
	switch c := messageCondition(text); {
	case attempt.MatchString(text), failedState.MatchString(text), c == investigation.ConditionRefused, c == investigation.ConditionUnavailable:
		return peerOf(text) != "" || dependencyWord.MatchString(text)
	}
	return false
}

// peerOf is the service a message names as its peer: the host name before an
// address, else a host with its port, else the host any failure names.
func peerOf(body string) string {
	if m := peerPair.FindStringSubmatch(body); m != nil && nameLike(m[1]) {
		return m[1]
	}
	if m := peerPort.FindStringSubmatch(body); m != nil && !codeFile.MatchString(m[1]) && hostName.MatchString(m[1]) && strings.ContainsFunc(m[1], func(r rune) bool { return r >= 'a' && r <= 'z' }) && nameLike(m[1]) {
		return m[1]
	}
	host, _ := failingHost(body)
	return host
}

func samePeer(a, b string) bool {
	a, _, _ = strings.Cut(a, ":")
	b, _, _ = strings.Cut(b, ":")
	return a == b
}

func (o *operationFailure) failure(lines []logLine, claim bool) failure {
	f, _ := recordFailure(maskMessage(statementOf(o.body)), true)
	if f.stands == investigation.ConditionNone && messageCondition(f.selected) == investigation.ConditionNone {
		f.stands = messageCondition(o.body)
	}
	first, last := o.at[0], o.at[len(o.at)-1]
	f.vague, f.warning, f.guarded, f.peer = false, o.warning, true, o.peer
	f.unmarked = !o.warning
	f.repeated = len(o.at) >= repeatedShape
	f.first, f.end, f.count = first, last+1, len(o.at)
	f.at, f.dated = lines[first].at, lines[first].dated
	if lines[last].dated {
		f.last = lines[last].at
	}
	f.connecting(o.body)
	f.code = messageCode(f.selected)
	f.words = o.words
	if o.healed {
		f.disposition = investigation.DispositionRecovered
	}
	for _, i := range o.at {
		lines[i].read = lines[i].read || claim
	}
	return f
}

// statementOf is the clause of a message that states the failed operation,
// or the shortest beginning that does. No level vouches for the rest of the
// message as part of a report, so none of it is quoted.
func statementOf(body string) string {
	start := 0
	for _, loc := range clauseMark.FindAllStringIndex(body, -1) {
		if clause := body[start:loc[0]]; failedOperation(clause) {
			return clause
		}
		if failedOperation(body[:loc[0]]) {
			return body[:loc[0]]
		}
		start = loc[1]
	}
	if clause := body[start:]; failedOperation(clause) {
		return clause
	}
	return body
}

// connecting reads a connection that "could not be established" as the
// operation that failed and its peer as unavailable to the application.
func (f *failure) connecting(body string) {
	if f.operation == "" && passiveConnect.MatchString(body) {
		f.operation, f.peer = "establish_connection", peerOf(body)
		f.stands, f.vague = investigation.ConditionUnavailable, false
	}
}

// unexplained reports that no failure read so far can be what is wrong with
// the run: each is a warning, simulated, recovered, handled or about stopping.
func unexplained(out []failure) bool {
	return !slices.ContainsFunc(out, func(f failure) bool {
		return !f.warning && f.disposition == investigation.DispositionNone && f.phase != investigation.PhaseShutdown
	})
}

// repeatedOperations are the failed operations one read repeats.
type repeatedOperations struct {
	presented  []failure
	withheld   []failure // when an error explains the run
	unexamined int
}

// withOperations adds the failed operations to the failures read, in line
// order, when none of those explains the run. A warning that repeats with
// its exception counts as one. When an error does, they are returned as
// withheld: how they rank against it is not decided here, but an error does
// not make them disappear.
func withOperations(ctx context.Context, lines []logLine, out []failure, ending Ending) ([]failure, repeatedOperations) {
	explained := !unexplained(out)
	found, unexamined := operationFailures(ctx, lines, ending, !explained)
	if explained {
		return out, repeatedOperations{withheld: found, unexamined: unexamined}
	}
	for i := range out {
		if f := &out[i]; f.warning && f.count >= repeatedShape && f.disposition == investigation.DispositionNone &&
			failedOperation(strings.Join(append([]string{f.wrapper, f.selected}, f.context...), " ")) {
			f.repeated = true
		}
	}
	out = append(out, found...)
	slices.SortStableFunc(out, func(a, b failure) int { return a.first - b.first })
	return out, repeatedOperations{presented: found, unexamined: unexamined}
}
