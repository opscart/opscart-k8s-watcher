package logsignal

import (
	"slices"
	"strings"
)

// Successes the application states about a peer or a named instance. A later
// one may recover a failure and any one may contradict it, so they are kept
// apart from the failures: dropping a group never loses them. Whether one
// recovers or contradicts a failure is decided in failure_recovery.go.

const (
	maxSuccesses = 4096
	// unrelatedSuccesses leaves room for successes about what has failed.
	unrelatedSuccesses = maxSuccesses * 3 / 4
)

type success struct {
	id          identity
	first, last int // line indexes
	count       int
}

type successes struct {
	entries []success
	index   map[identity]int
	about   map[uint64]struct{} // the peers and instances of entries
	dropped int                 // records beyond the bounds
	// workers are who reported a connection that names no instance, by entry:
	// only there does it matter whose attempt succeeded (failure_recovery.go).
	workers map[int][]workerLine
	// unnamed are records that something recovered without naming a peer or an
	// instance, by what they do say.
	unnamed map[string]unnamedSuccess
}

// unnamedSuccess is the last such record. words are what it calls the thing
// that recovered, "broker" in "broker reconnected", and none in "connection
// re-established". They name no identity and recover nothing.
type unnamedSuccess struct {
	operation uint64
	words     []string
	last      int
}

const maxUnnamed = 64

func (s *successes) addUnnamed(operation uint64, raw string, line int) {
	body, _ := recordWordsOf(raw)
	words := nameWords(body)
	key := strings.Join(words, " ")
	if _, ok := s.unnamed[key]; !ok && len(s.unnamed) >= maxUnnamed {
		key, words = "", nil // it still leaves recovery open
	}
	s.unnamed[key] = unnamedSuccess{operation, words, line}
}

// nameWords are the words of a text that may name a thing, without those that
// say that it recovered or how.
func nameWords(text string) []string {
	var out []string
	for part := range strings.FieldsFuncSeq(text, func(r rune) bool { return !isASCIILetter(r) }) {
		for _, w := range camelWords(part) {
			if len(w) >= 3 && !genericWords[w] && !stopWords[w] && !recoveryWords[w] && !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
	}
	slices.Sort(out)
	return out
}

var recoveryWords = map[string]bool{"connection": true, "connections": true, "connect": true, "attempts": true, "retries": true, "successful": true,
	"success": true, "back": true, "online": true, "now": true, "the": true, "has": true, "been": true, "was": true, "are": true, "info": true}

// workerLine is the last line on which a worker reported something.
type workerLine struct {
	worker uint64
	last   int
}

func newSuccesses() *successes {
	return &successes{workers: map[int][]workerLine{}, index: map[identity]int{}, about: map[uint64]struct{}{}, unnamed: map[string]unnamedSuccess{}}
}

// add counts a success; related says that a failure concerns the same peer
// or instance.
func (s *successes) add(id identity, worker uint64, line int, related bool) {
	if i, ok := s.index[id]; ok {
		s.entries[i].last = line
		s.entries[i].count++
		if id.scope == uint64(NotApplicable) {
			s.by(i, worker, line)
		}
		return
	}
	if len(s.entries) >= maxSuccesses || !related && len(s.entries) >= unrelatedSuccesses {
		s.dropped++
		return
	}
	s.index[id] = len(s.entries)
	if id.scope == uint64(NotApplicable) {
		s.by(len(s.entries), worker, line)
	}
	s.entries = append(s.entries, success{id, line, line, 1})
	for _, part := range []uint64{id.dependency, id.scope} {
		if part > uint64(NotApplicable) {
			s.about[part] = struct{}{}
		}
	}
}

// by notes who reported entry i. Of more than maxWorkers the latest are kept.
func (s *successes) by(i int, worker uint64, line int) {
	list := s.workers[i]
	at := slices.IndexFunc(list, func(w workerLine) bool { return w.worker == worker })
	if at < 0 && len(list) == maxWorkers {
		at = 0
	}
	if at >= 0 {
		list = slices.Delete(list, at, at+1)
	}
	s.workers[i] = append(list, workerLine{worker, line})
}

// concern reports a success about the peer or the instance of id.
func (s *successes) concern(id identity) bool {
	_, peer := s.about[id.dependency]
	_, instance := s.about[id.scope]
	return peer || instance
}

// concerns reports that both name the same peer or the same instance. That
// is enough to keep one beside the other, and too little to relate them.
func (id identity) concerns(other identity) bool {
	return id.dependency > uint64(NotApplicable) && id.dependency == other.dependency ||
		id.scope > uint64(NotApplicable) && id.scope == other.scope
}

// successVerbs maps the forms in which a record names a completed operation
// to its verb: "published", and "publish" in "publish succeeded".
var successVerbs = func() map[string]string {
	out := map[string]string{"sent": "send", "read": "read", "written": "write", "wrote": "write", "found": "find", "bound": "bind",
		"got": "get", "built": "build", "ran": "run", "reconnected": connects, "reconnect": connects, "connection": connects,
		"established": "establish", "re-established": "establish", "reestablished": "establish"}
	for _, v := range failureVerbs {
		if v == "restore" || v == "resume" {
			continue // "restored" says that something works again, not what
		}
		out[v], out[strings.TrimSuffix(v, "e")+"ing"], out[strings.TrimSuffix(v, "e")+"ed"] = v, v, v
		if strings.HasSuffix(v, "y") {
			out[strings.TrimSuffix(v, "y")+"ied"] = v
		}
	}
	return out
}()

// denied are words that turn a statement of success into something else.
var denied = []string{" not ", "n't", "fail", "reject", "refus", "error", "unable", "cannot", "denied", "retry", "lost", "without", "no longer"}

// statesSuccess reports whether a record that is no failure may state a
// success. recovered says that it has a word of recovery, worked that it has
// one of ordinary work done.
func statesSuccess(lower string, recovered, worked bool) bool {
	if !recovered && !worked && !(containsAny(lower, "established", "connected to", " is ") && working.MatchString(lower)) {
		return false
	}
	return !containsAny(lower, denied...)
}

// successIdentity is what the success concerns. ok is false when it names
// neither a peer nor an instance: it can then recover nothing, and only leave
// open whether something did.
func (n *Identities) successIdentity(raw string, recovered bool) (id identity, ok bool) {
	body := raw
	if i := strings.LastIndexByte(raw[:min(len(raw), 160)], ']'); i >= 0 {
		body = raw[i+1:] // the thread names a worker, not what succeeded
	}
	peer, port := address(body)
	if peer == "" && recovered {
		peer = peerOf(body)
	}
	operation := ""
	for w := range strings.FieldsSeq(body) {
		if verb := successVerbs[strings.ToLower(strings.Trim(w, ".,:;!()"))]; verb != "" {
			operation = operationClass(verb, "")
			break
		}
	}
	id = n.about(peer, port, operation, []string{body})
	return id, id.dependency != uint64(Unknown) || id.scope > uint64(NotApplicable)
}
