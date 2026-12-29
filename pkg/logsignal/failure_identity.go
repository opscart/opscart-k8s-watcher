package logsignal

import (
	"hash/maphash"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// What tells one failure from another: the execution it was read from, the
// dependency and port, the operation and the named instance (partition 7,
// order 77) it concerns. The values may be anything an application prints, so
// none leaves this file: during a read they are compared as keyed hashes, and
// what is kept afterwards are small numbers that mean nothing elsewhere.

// Ref stands for one value within one investigation.
type Ref uint32

const (
	// Unknown: the record does not say. Two unknown values are never shown to
	// be the same.
	Unknown Ref = 0
	// NotApplicable: the operation has no such part. A connection concerns the
	// endpoint as a whole, so it has no scope unless the record names one.
	NotApplicable Ref = 1
)

// Identity is what a failure or a success is about. Port is zero when the
// record names none.
type Identity struct {
	Execution  Ref
	Dependency Ref
	Port       uint16
	Operation  Ref
	Scope      Ref
}

// Identities numbers the values of one investigation, so that the segments
// of one log can be compared. It is not safe for concurrent use.
type Identities struct {
	seed   maphash.Seed
	tokens map[uint64]Ref
}

func NewIdentities() *Identities {
	return &Identities{seed: maphash.MakeSeed(), tokens: map[uint64]Ref{}}
}

func (n *Identities) token(h uint64) Ref {
	if h <= uint64(NotApplicable) {
		return Ref(h)
	}
	t, ok := n.tokens[h]
	if !ok {
		t = Ref(len(n.tokens)) + NotApplicable + 1
		n.tokens[h] = t
	}
	return t
}

func (n *Identities) of(execution uint64, id identity) Identity {
	return Identity{Execution: n.token(execution), Dependency: n.token(id.dependency), Port: id.port,
		Operation: n.token(id.operation), Scope: n.token(id.scope)}
}

// hash is the keyed hash of s, never one of the reserved tokens. An empty
// value is unknown.
func (n *Identities) hash(s string) uint64 {
	if s == "" {
		return uint64(Unknown)
	}
	return reserved(maphash.String(n.seed, s))
}

func reserved(h uint64) uint64 {
	if h <= uint64(NotApplicable) {
		return h + 2
	}
	return h
}

// execution identifies the verified run a read covers, unknown when the
// caller could not name it.
func (n *Identities) execution(t investigation.Target) uint64 {
	if t.PodUID == "" || t.Run.ContainerID == "" {
		return uint64(Unknown)
	}
	return reserved(maphash.Comparable(n.seed, [4]string{t.Cluster, t.PodUID, t.Container, t.Run.ContainerID}))
}

// identity is an Identity during a read, as keyed hashes.
type identity struct {
	dependency, operation, scope uint64
	port                         uint16
}

// failureIdentity reads the identity of a report from its own messages. host
// is the peer the report is presented with, when it names one.
func (n *Identities) failureIdentity(f failure, host string) identity {
	peer, port := address(f.peer)
	if peer == "" {
		peer = f.peer
	}
	var kept [12]string // a report repeats its message as its context
	texts := kept[:0]
	for _, list := range [][]string{{f.selected, f.stated, f.wrapper}, f.context} {
		for _, t := range list {
			if t != "" && !slices.Contains(texts, t) {
				texts = append(texts, t)
			}
		}
	}
	for _, t := range texts {
		if peer != "" {
			break
		}
		peer, port = address(t)
	}
	if peer == "" {
		peer = host
	}
	for i := 0; i < len(texts) && port == 0; i++ {
		if h, p := address(texts[i]); strings.EqualFold(h, peer) {
			port = p // the peer was named apart from its port
		}
	}
	verb, _, _ := strings.Cut(f.operation, "_")
	return n.about(peer, port, operationClass(verb, f.operation), texts)
}

func (n *Identities) about(peer string, port uint16, operation string, texts []string) identity {
	id := identity{dependency: n.hash(strings.ToLower(peer)), port: port, operation: n.hash(operation), scope: n.scope(texts)}
	if id.scope == uint64(Unknown) && operation == connects {
		id.scope = uint64(NotApplicable)
	}
	return id
}

const connects = "connect"

// workOf is what the application was doing, as a hash that tells two
// operations of one kind apart: creating a shipment and creating an invoice.
// It is unknown when the report names no object, and when the operation only
// obtains something for other work, as opening a connection does: that may be
// part of any other operation.
func (n *Identities) workOf(f failure) uint64 {
	verb, object, _ := strings.Cut(f.attempted(), "_")
	if object == "" || operationClass(verb, f.operation) == connects || acquiring[verb] || strings.HasSuffix(object, "connection") {
		return uint64(Unknown)
	}
	return n.hash(verb + "_" + object)
}

// attempted is the operation of a report, or in the same form the verb and
// object of one that is not among the known verbs. A word that begins a name
// or a value, such as tenant-7, is not part of it.
func (f failure) attempted() string {
	if f.operation != "" {
		return f.operation // before the search, which runs for each report
	}
	for _, text := range [...]string{f.selected, f.wrapper} {
		if m := attemptPhrase.FindStringSubmatch(text); m != nil && !stopWords[strings.ToLower(m[2])] {
			return strings.ToLower(m[1] + "_" + m[2])
		}
	}
	return ""
}

var attemptPhrase = withWords(`(?i)\b(?:failed to|unable to|could ?not|couldn't|cannot|can't)\s+([a-z]{2,24})\s+(?:(?:the|a|an)\s+)?([a-z]{2,24})(?:[\s:,;.]|$)`, "failed to", "unable to", "could", "cannot", "can't")

// operationClass is the verb by which an attempt and its later success are
// the same operation.
func operationClass(verb, operation string) string {
	if verb == "reach" || operation == "establish_connection" {
		return connects
	}
	return verb
}

// address is the first host with a port that text names. A clock time, a
// source line and a counter are none: the host holds a letter or is an IP
// address, and is dotted, hyphenated or introduced as a peer.
func address(text string) (string, uint16) {
	for from := 0; ; {
		i := strings.IndexByte(text[from:], ':')
		if i < 0 {
			return "", 0
		}
		colon := from + i
		from = colon + 1
		end, port := from, 0
		for end < len(text) && end-from < 6 && text[end] >= '0' && text[end] <= '9' {
			port = port*10 + int(text[end]-'0')
			end++
		}
		if n := end - from; n < 2 || n > 5 || port > 65535 || end < len(text) && (isAlnum(text[end]) || text[end] == '_') ||
			end+1 < len(text) && text[end] == ':' && isAlnum(text[end+1]) {
			continue
		}
		start := hostStart(text, colon)
		host := strings.Trim(text[start:colon], ".-")
		if start > 1 && text[start-1] == '/' && text[start-2] != '/' && ipAddress.MatchString(host) {
			named := text[hostStart(text, start-1) : start-1] // "name/10.0.0.1:9092", as a JVM prints one
			if strings.ContainsFunc(named, isASCIILetter) {
				return named, uint16(port)
			}
		}
		if len(host) > 253 || codeFile.MatchString(host) {
			continue
		}
		if !strings.ContainsFunc(host, isASCIILetter) {
			if ipAddress.MatchString(host) {
				return host, uint16(port)
			}
			continue
		}
		if strings.ContainsAny(host, ".-") || start >= 3 && text[start-3:start] == "://" || introducesPeer(text[:start]) {
			return host, uint16(port)
		}
	}
}

func hostStart(text string, end int) int {
	for end > 0 && (isAlnum(text[end-1]) || text[end-1] == '.' || text[end-1] == '-') {
		end--
	}
	return end
}

func isASCIILetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// introducesPeer reports text that ends with a word that a peer follows.
func introducesPeer(text string) bool {
	text = strings.TrimRight(text, " =\t\"'(")
	word := strings.ToLower(text[strings.LastIndexAny(text, " =\t\"'(")+1:])
	return peerWords[word]
}

var peerWords = map[string]bool{"to": true, "at": true, "on": true, "with": true, "from": true, "host": true, "server": true,
	"broker": true, "upstream": true, "endpoint": true, "tcp": true, "lookup": true, "node": true, "peer": true}

// readings are names of values that describe a state and not an instance.
var readings = map[string]bool{"active": true, "idle": true, "total": true, "waiting": true, "size": true, "count": true, "max": true,
	"min": true, "used": true, "free": true, "pending": true, "queued": true, "capacity": true, "retries": true, "elapsed": true,
	"duration": true, "timeout": true, "errors": true, "failed": true, "processed": true, "length": true, "bytes": true, "offset": true,
	"lag": true, "time": true, "timestamp": true, "seq": true, "ms": true, "seconds": true, "records": true, "rows": true, "items": true}

const maxScopeParts = 8

// scope is the named instance the texts are about: every noun with a number
// or an id, path and quoted name in them, in any order and however often
// each is said. An amount, a duration, a reading such as active=10 and an
// address name no instance. What it wrongly takes for one only separates
// groups that are presented together (failurePattern).
func (n *Identities) scope(texts []string) uint64 {
	var parts [maxScopeParts]uint64
	found := 0
	add := func(noun, value string) {
		var h maphash.Hash
		h.SetSeed(n.seed)
		h.WriteString(strings.ToLower(noun))
		h.WriteByte(0)
		h.WriteString(value)
		part := h.Sum64()
		switch {
		case slices.Contains(parts[:found], part):
		case found < maxScopeParts:
			parts[found] = part
			found++
		default:
			parts[found-1] ^= part // still tells it from another
		}
	}
	names := func(noun string) bool {
		w := strings.ToLower(noun)
		return len(w) >= 2 && !readings[w] && !notNoun[w] && !stopWords[w] && levelNames[w] == severityUnknown && strings.Trim(w, "abcdefghijklmnopqrstuvwxyz_-.") == ""
	}
	for _, text := range texts {
		previous := ""
		for raw := range strings.FieldsSeq(text) {
			w := strings.Trim(raw, "()[]{},;:.!?")
			noun := previous
			previous = w
			if key, value, pair := cutPair(w); pair {
				value = strings.Trim(value, `"'`)
				if names(key) && strings.ContainsAny(value, digits) && !amount(value) {
					add(key, value)
				}
				continue
			}
			switch {
			case raw[0] == '[' || strings.Contains(w, "://"):
			case len(w) > 2 && len(w) <= 66 && strings.IndexByte("'\"`", w[0]) >= 0 && w[len(w)-1] == w[0]:
				add("", w[1:len(w)-1])
			case strings.IndexByte(w, '/') >= 0:
				if strings.ContainsFunc(w, isASCIILetter) {
					if host, _ := address(w); host == "" {
						add("", w)
					}
				}
			case strings.ContainsAny(w, digits) && !amount(w) && !strings.Contains(w, ":") && names(noun):
				add(noun, w)
			}
		}
	}
	if found == 0 {
		return uint64(Unknown)
	}
	slices.Sort(parts[:found])
	return reserved(maphash.Comparable(n.seed, parts))
}

// cutPair splits key=value and key#value.
func cutPair(w string) (key, value string, ok bool) {
	if i := strings.IndexAny(w, "=#"); i > 0 {
		return w[:i], w[i+1:], true
	}
	return "", "", false
}

// amount reports a number with a unit, such as 30000ms, 28MiB or 97%.
func amount(w string) bool {
	unit := strings.TrimLeft(w, digits+".,")
	if unit == "" || len(unit) == len(w) {
		return false
	}
	switch strings.ToLower(unit) {
	case "ms", "s", "m", "h", "us", "ns", "b", "k", "kb", "mb", "gb", "ki", "mi", "gi", "kib", "mib", "gib", "%", "x":
		return true
	}
	return false
}

// workerOf is the thread or worker a record names in brackets before its
// message, or the runtime as the one an exception ended. It is unknown when
// the record names none.
func (n *Identities) workerOf(header string) uint64 {
	header = header[:min(len(header), 160)]
	if _, rest, ended := strings.Cut(header, `Exception in thread "`); ended {
		name, _, _ := strings.Cut(rest, `"`)
		return n.hash(name)
	}
	for {
		open := strings.IndexByte(header, '[')
		if open < 0 {
			return uint64(Unknown)
		}
		size := strings.IndexByte(header[open:], ']')
		if size < 0 {
			return uint64(Unknown)
		}
		name := strings.TrimSpace(header[open+1 : open+size])
		if strings.ContainsFunc(name, isASCIILetter) && !strings.ContainsAny(name, "= :/") && levelNames[strings.ToLower(name)] == severityUnknown {
			return n.hash(name)
		}
		header = header[open+size:]
	}
}
