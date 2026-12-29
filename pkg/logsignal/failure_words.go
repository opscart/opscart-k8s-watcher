package logsignal

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Generic features of a failure report. Every value returned here is a
// fixed label, a validated identifier or a sanitized reference; message text
// is only matched, never kept. The vocabularies are English condition
// words, generic verbs and operating-system error names: none names a
// product, service, framework or exception class.

// failureVerbs are the operations a "failed to <verb>" statement may name.
var failureVerbs = []string{"initialize", "start", "load", "create", "open", "connect", "read", "write",
	"register", "configure", "instantiate", "resolve", "bind", "parse", "verify", "send", "receive", "fetch",
	"acquire", "obtain", "process", "execute", "apply", "close", "invoke", "deploy", "mount", "refresh",
	"authenticate", "authorize", "decode", "encode", "deserialize", "serialize", "validate", "publish",
	"subscribe", "consume", "launch", "boot", "bootstrap", "run", "stop", "get", "update", "delete", "save",
	"find", "lookup", "access", "allocate", "attach", "listen", "upload", "download", "query", "migrate",
	"resume", "call", "reach", "commit", "flush", "poll", "renew", "retrieve", "lock", "list", "schedule", "import",
	"export", "sync", "handle", "build", "generate", "insert", "notify", "prepare", "provision", "restore", "scan",
	"sign", "transform", "upgrade", "replicate", "join", "claim", "lease", "rotate",
	"submit", "assign", "post", "reserve", "complete", "calculate", "transfer", "establish"}

var (
	failedVerb = withWords(`(?i)\b(?:failed|unable|could ?not|couldn't|cannot|can't|error)\s+(?:to\s+)?([a-z]+)\b`, "failed", "unable", "could", "cannot", "can't", "error")
	// operationTail is what follows the verb: words up to punctuation, a
	// quote or a preposition.
	operationTail = regexp.MustCompile(`^(?:\s+(?:the|a|an)\b)?((?:\s+[A-Za-z][A-Za-z0-9]{0,47}){0,4})`)
	stopWords     = map[string]bool{"for": true, "in": true, "on": true, "from": true, "to": true, "with": true,
		"while": true, "because": true, "due": true, "at": true, "of": true, "by": true, "after": true, "into": true,
		"and": true, "or": true, "is": true, "was": true}
	camelWord = regexp.MustCompile(`^[A-Z]?[a-z0-9]+[A-Z][A-Za-z0-9]*$|^[A-Z][a-z0-9]*[A-Z][A-Za-z0-9]*$`)

	// applicationStart is a report that the application itself did not start.
	// That a named server or service did not, or that something failed during
	// startup, does not say it.
	applicationStart = regexp.MustCompile(`\b(?:application run failed|application (?:failed to start|start(?:-?up)? failed)|context initialization failed|error starting (?:the )?(?:[\w.$-]*(?:application|context)|(?:web ?)?server|service|host)\b|(?:failed|unable) to (?:start|boot|launch) (?:the )?(?:[\w.$-]*(?:application|context|app)|(?:web ?)?server|service|host)\b)`)
	// startupStatement is a failure report that places itself in startup.
	// Initializing a component is not one: a running application also
	// initializes connection pools and clients.
	startupStatement = regexp.MustCompile(`\b(?:application run failed|application failed to start|(?:error|failure) (?:during|on|at) (?:application )?start-?up|(?:start-?up|application start) failed|failed during start-?up|context initialization failed|error starting (?:the )?[\w.$-]*(?:application|context|server|service|host)\b|(?:failed|unable) to (?:start|boot|launch) (?:the )?[\w.$-]*(?:application|context|server|service|host|app)\b)`)
	// startingText is a record of the application itself starting.
	startingText = withWords(`\bstarting\s+(?:up\b|(?:the\s+)?[\w.$-]*(?:application|service|server|app|worker|daemon|host)\b)|\bwith pid \d+|\bwaiting for application startup\b|\bapplication starting\b|\bbooting (?:worker|application|server)\b`, "starting", "with pid ", "waiting for application", "booting ")
	// startupDone is a record that startup completed, in addition to the
	// lifecycle categories.
	startupDone  = withWords(`\b(?:listening on (?:port\b|:?\d|http)|startup complete|application started|server started|application startup complete|started [\w.$-]+ in \d+(?:\.\d+)? ?(?:s|ms|seconds)\b)`, "listening on ", "started", "startup complete")
	shutdownText = regexp.MustCompile(`\b(?:in destruction|being destroyed|shutting down|during shutdown|while (?:closing|stopping)|has been closed|already closed)\b`)
	// shutdownThread is the thread a runtime runs shutdown hooks on, as a
	// record names it: "[ApplicationShutdownHook]".
	shutdownThread = withWords(`\[[\w-]*[Ss]hutdown-?[Hh]ook[\w-]*\]`, "hutdown")
	// shutdownMarker is a non-failure record that announces stopping.
	shutdownMarker = withWords(`\b(?:stopping|shutting down|graceful shutdown|shutdown (?:initiated|requested|hook)|closing (?:application|context|server)|destroying|received (?:signal|sigterm)|(?:worker|process|server|application|service|master)(?: \S+)? exiting)\b`, "stopping", "shutting down", "shutdown", "closing ", "destroying", "received sig", "exiting")

	// recoveryText is a record that something succeeded after failing.
	recoveryText = withWords(`\b(?:recovered|reconnected|re-?established|restored|succeeded|connected|resumed|retry successful|back online)\b`, "recovered", "connected", "established", "restored", "succeeded", "resumed", "retry successful", "back online")
	// handledText is a failure report that says it was expected or ignored.
	handledText = regexp.MustCompile(`\b(?:ignor(?:ed|ing)|expected (?:exception|error|failure)|safe to ignore|can be (?:safely )?ignored|handled gracefully|(?:exception|error) (?:was )?handled|handled (?:exception|error)|continuing without)\b`)
	// genericWords do not tell one report from another.
	genericWords = map[string]bool{"failed": true, "failure": true, "error": true, "errors": true, "exception": true,
		"unable": true, "could": true, "cannot": true, "retry": true, "retrying": true, "attempt": true, "after": true,
		"will": true, "with": true, "from": true, "into": true, "that": true, "this": true, "while": true, "successfully": true,
		"connected": true, "reconnected": true, "succeeded": true, "recovered": true, "restored": true, "resumed": true,
		"established": true, "again": true, "seconds": true, "caused": true}

	quoted = withWords(`'[^']*'|"[^"]*"|`+"`[^`]*`", "'", `"`, "`")
	uriRef = regexp.MustCompile(`\b([a-z][a-z0-9+.-]{1,15})://([^\s'"<>()\[\]]+)`)

	hostName  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*(?::\d{1,5})?$`)
	typeName  = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:[.+][A-Za-z_$][\w$]*)*$`)
	fileName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\.[A-Za-z0-9]{1,8}$`)
	longDigit = regexp.MustCompile(`[0-9]{8,}`)
)

// verbForm maps "initialise", "initializing" and "creating" to their verb.
func verbForm(word string) string {
	w := strings.ToLower(word)
	w = strings.Replace(w, "initialis", "initializ", 1)
	for _, v := range failureVerbs {
		switch w {
		case v, v + "ing", strings.TrimSuffix(v, "e") + "ing", v + v[len(v)-1:] + "ing":
			return v
		}
	}
	return ""
}

// operation is the first "failed to <verb> <object>" statement in text, as
// verb_object: the object is the phrase's last type-like word, else its
// plain words (at most three, joined by underscores). A word that is the
// start of an identifier such as cold-7 or orders.v2 is not part of it.
func operation(text string) string {
	for _, m := range failedVerb.FindAllStringSubmatchIndex(text, -1) {
		verb := verbForm(text[m[2]:m[3]])
		if verb == "" {
			continue
		}
		rest := text[m[1]:]
		tm := operationTail.FindStringSubmatchIndex(rest)
		words := strings.Fields(rest[tm[2]:tm[3]])
		if after := rest[tm[3]:]; len(after) > 1 && strings.ContainsRune("-_./:", rune(after[0])) &&
			isAlnum(after[1]) && len(words) > 0 {
			words = words[:len(words)-1] // the last word begins an identifier
		}
		var camel string
		var plain []string
		for _, w := range words {
			if stopWords[strings.ToLower(w)] {
				break
			}
			if camelWord.MatchString(w) {
				camel = w
			} else if len(plain) < 3 {
				plain = append(plain, strings.ToLower(w))
			}
		}
		parts := plain
		if camel != "" {
			parts = []string{camel}
		}
		for _, p := range parts {
			if !SafeLabel(strings.ToLower(p)) || !nameLike(p) {
				return verb
			}
		}
		if object := strings.Join(parts, "_"); object != "" && len(object) <= 48 {
			return verb + "_" + object
		}
		return verb
	}
	return ""
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// conditionWords are condition phrases in an exception type name, as
// lower-case word sequences, with where they stand.
var conditionWords = []struct {
	words  []string
	prefix bool // the condition precedes its subject, as in InvalidConfiguration
	c      investigation.Condition
}{
	{[]string{"not", "found"}, false, investigation.ConditionNotFound},
	{[]string{"no", "such"}, true, investigation.ConditionNotFound},
	{[]string{"unknown"}, true, investigation.ConditionNotFound},
	{[]string{"missing"}, true, investigation.ConditionMissing},
	{[]string{"missing"}, false, investigation.ConditionMissing},
	{[]string{"not", "available"}, false, investigation.ConditionUnavailable},
	{[]string{"unavailable"}, false, investigation.ConditionUnavailable},
	{[]string{"timed", "out"}, false, investigation.ConditionTimedOut},
	{[]string{"timeout"}, false, investigation.ConditionTimedOut},
	{[]string{"refused"}, false, investigation.ConditionRefused},
	{[]string{"access", "denied"}, false, investigation.ConditionDenied},
	{[]string{"denied"}, false, investigation.ConditionDenied},
	{[]string{"forbidden"}, false, investigation.ConditionDenied},
	{[]string{"not", "allowed"}, false, investigation.ConditionDenied},
	{[]string{"unauthorized"}, false, investigation.ConditionUnauthenticated},
	{[]string{"unauthenticated"}, false, investigation.ConditionUnauthenticated},
	{[]string{"null"}, true, investigation.ConditionNullValue},
	{[]string{"already", "exists"}, false, investigation.ConditionExists},
	{[]string{"exists"}, false, investigation.ConditionExists},
	{[]string{"duplicate"}, true, investigation.ConditionExists},
	{[]string{"out", "of"}, true, investigation.ConditionExhausted},
	{[]string{"exhausted"}, false, investigation.ConditionExhausted},
	{[]string{"exceeded"}, false, investigation.ConditionExhausted},
	{[]string{"expired"}, false, investigation.ConditionExpired},
	{[]string{"expired"}, true, investigation.ConditionExpired},
	{[]string{"invalid"}, true, investigation.ConditionInvalid},
	{[]string{"illegal"}, true, investigation.ConditionInvalid},
}

// typeCondition reads a condition and its subject from an exception type's
// own words: OrderQueueNotFoundException is not_found about
// order_queue.
func typeCondition(typ string) (investigation.Condition, string) {
	name := simpleName(typ)
	for _, suffix := range []string{"Exception", "Error", "Failure", "Fault", "Rejection"} {
		name = strings.TrimSuffix(name, suffix)
	}
	parts := camelWords(name)
	for _, cw := range conditionWords {
		n := len(cw.words)
		if len(parts) < n {
			continue
		}
		var rest []string
		switch {
		case cw.prefix && equalWords(parts[:n], cw.words):
			rest = parts[n:]
		case !cw.prefix && equalWords(parts[len(parts)-n:], cw.words):
			rest = parts[:len(parts)-n]
		default:
			continue
		}
		if cw.c == investigation.ConditionRefused && (len(rest) == 0 || rest[len(rest)-1] != "connection") {
			continue // a refusal by a rule, not by a peer
		}
		if cw.c == investigation.ConditionNullValue || len(rest) > 4 {
			return cw.c, ""
		}
		for _, w := range rest {
			if len(w) > 24 || !isLetters(w) {
				return cw.c, ""
			}
		}
		return cw.c, strings.Join(rest, "_")
	}
	return investigation.ConditionNone, ""
}

// messageConditions are fixed phrases, tested in order on a message with
// quoted values removed. A pattern matches nothing without one of its needs,
// and a plain search for those is much cheaper on a long message.
var messageConditions = []struct {
	needs []string
	re    *regexp.Regexp
	c     investigation.Condition
}{
	{[]string{"expired"}, expiredText, investigation.ConditionExpired},
	{[]string{"found", "exist", "no such"}, regexp.MustCompile(`\b(?:could not|cannot|can't) be found\b|\b(?:was|were|is|are) not found\b|\bnot found\b|\bdoes not exist\b|\bdo not exist\b|\bno such\b`), investigation.ConditionNotFound},
	{[]string{"missing", "not set", "unbound"}, regexp.MustCompile(`\b(?:is|are|was) (?:missing|not set)\b|\bmissing required\b|\bunbound variable\b`), investigation.ConditionMissing},
	{[]string{"available"}, regexp.MustCompile(`\bunavailable\b|\bnot available\b`), investigation.ConditionUnavailable},
	{[]string{"timed out", "timeout", "deadline"}, regexp.MustCompile(`\btimed out\b|\btimeout\b|\bdeadline exceeded\b`), investigation.ConditionTimedOut},
	{[]string{"refused"}, regexp.MustCompile(`\brefused (?:the |our |a )?connections?\b|\bconnections? (?:was |were |is |to \S+ )?(?:actively )?refused\b|\bactively refused\b`), investigation.ConditionRefused},
	{[]string{"denied", "forbidden", "authorized", "permitted"}, regexp.MustCompile(`\bpermission denied\b|\baccess (?:is )?denied\b|\bforbidden\b|\bnot authorized\b|\bnot permitted\b`), investigation.ConditionDenied},
	{[]string{"unauth", "authentication failed", "invalid credentials", "login failed"}, regexp.MustCompile(`\bunauthorized\b|\bunauthenticated\b|\bauthentication failed\b|\binvalid credentials\b|\blogin failed\b`), investigation.ConditionUnauthenticated},
	{[]string{"already exists"}, regexp.MustCompile(`\balready exists\b`), investigation.ConditionExists},
	{[]string{"memory", "space", "exceeded", "exhausted", "open files"}, regexp.MustCompile(`\bout of memory\b|\bno space left\b|\bquota exceeded\b|\blimit exceeded\b|\bexhausted\b|\btoo many open files\b`), investigation.ConditionExhausted},
	{[]string{"invalid", "malformed"}, regexp.MustCompile(`\binvalid\b|\bmalformed\b`), investigation.ConditionInvalid},
}

var (
	// expiredText is a statement that something expired; a message that only
	// speaks of expiry, or denies it, does not match.
	expiredText = regexp.MustCompile(`\b(?:is|are|has|have|was|were|been|secrets?|tokens?|certificates?|credentials?|passwords?|licen[sc]es?|sessions?|keys?)\s+expired\b`)
	// expiredThing is what the statement says expired, as a fixed label.
	expiredThing = regexp.MustCompile(`\b(client secret|certificate|token|password|licen[sc]e|session|credential|key|secret)s?\b[^.;]{0,120}\bexpired\b`)
)

func expiredSubject(msg string) string {
	m := expiredThing.FindStringSubmatch(strings.ToLower(quoted.ReplaceAllString(msg, " ")))
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[1], " ", "_")
}

// nullValue is tested on the whole message: Python quotes the type name.
var nullValue = regexp.MustCompile(`\bnonetype\b|null ?pointer|\bnil pointer\b|null reference|cannot read propert(?:y|ies) of (?:undefined|null)|\bundefined is not\b`)

func messageCondition(msg string) investigation.Condition {
	if lower := strings.ToLower(msg); containsAny(lower, "none", "null", "nil", "undefined") && nullValue.MatchString(lower) {
		return investigation.ConditionNullValue
	}
	text := strings.ToLower(quoted.ReplaceAllString(msg, " "))
	for _, mc := range messageConditions {
		if containsAny(text, mc.needs...) && mc.re.MatchString(text) {
			return mc.c
		}
	}
	return investigation.ConditionNone
}

func containsAny(text string, parts ...string) bool {
	return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(text, p) })
}

// codeConditions are operating-system error names.
var codeConditions = map[string]investigation.Condition{
	"ECONNREFUSED": investigation.ConditionRefused, "ENOTFOUND": investigation.ConditionNotFound,
	"ENOENT": investigation.ConditionNotFound, "ETIMEDOUT": investigation.ConditionTimedOut,
	"EACCES": investigation.ConditionDenied, "EPERM": investigation.ConditionDenied,
	"EEXIST": investigation.ConditionExists, "ENOSPC": investigation.ConditionExhausted,
	"EMFILE": investigation.ConditionExhausted,
}

// reference returns the host and sanitized path of the first URI the
// message names. A URI with user information is never kept; a query and a
// fragment are dropped; a path segment that is not a safe label is
// redacted.
func reference(msg string) (host, path string) {
	if !strings.Contains(msg, "://") {
		return "", ""
	}
	m := uriRef.FindStringSubmatch(msg)
	if m == nil {
		return "", ""
	}
	rest, _, _ := strings.Cut(m[2], "?")
	rest, _, _ = strings.Cut(rest, "#")
	rest = strings.TrimRight(rest, ".,;:")
	h, p, _ := strings.Cut(rest, "/")
	if strings.Contains(h, "@") || !hostName.MatchString(h) || len(h) > 253 {
		return "", ""
	}
	var segments []string
	for _, s := range strings.Split(p, "/") {
		switch {
		case s == "":
			continue
		case len(segments) == 6:
			segments = append(segments, "[redacted]")
		case len(s) <= 63 && SafeLabel(strings.ToLower(s)) && nameLike(s) && !generated(s):
			segments = append(segments, s)
		default:
			segments = append(segments, "[redacted]")
		}
		if len(segments) > 6 {
			break
		}
	}
	if len(segments) > 0 {
		path = "/" + strings.Join(segments, "/")
	}
	return h, path
}

// safeType returns an exception type when it is an identifier and not
// shaped like a credential.
func safeType(t string) string {
	t = strings.TrimSuffix(t, ":")
	if len(t) > 200 || !typeName.MatchString(t) || longDigit.MatchString(t) {
		return ""
	}
	for _, seg := range strings.FieldsFunc(t, func(r rune) bool { return r == '.' || r == '+' }) {
		if len(seg) > 80 || !SafeLabel(strings.ToLower(seg)) && strings.ContainsAny(seg, "0123456789") || credentialShaped(seg) || generated(seg) {
			return ""
		}
		lower := strings.ToLower(seg)
		for _, prefix := range []string{"sk-", "sk_", "ghp_", "gho_", "github_pat_", "xox", "eyj", "akia", "asia"} {
			if strings.HasPrefix(lower, prefix) {
				return ""
			}
		}
	}
	return t
}

// sourceFile is the base name of a reported source path and its line.
func sourceFile(path, line string) (string, int) {
	path = strings.TrimPrefix(path, "file://")
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		path = path[i+1:]
	}
	n, err := strconv.Atoi(line)
	if !fileName.MatchString(path) || generated(path) || err != nil || n <= 0 || n > 10_000_000 {
		return "", 0
	}
	return path, n
}

// credentialShaped reports an identifier that looks generated rather than
// named: a long run of digits, or letters and digits alternating. Such a
// value may be a key, token or signature, so it is never kept even where
// its position suggests a name.
func credentialShaped(s string) bool {
	digits, _, switches, _ := shape(s)
	return longDigit.MatchString(s) || digits > 0 && switches >= 5
}

// nameLike reports a value shaped like a name a person chose: few digits
// and few case changes. A resource path segment or an operation's object is
// kept only when it is name-like; a random key, even one without digits,
// changes case often.
func nameLike(s string) bool {
	digits, _, _, humps := shape(s)
	return !credentialShaped(s) && digits <= 4 && humps <= 3
}

// shape counts the digits and letters of s, the changes between a digit and
// a letter, and the lower- to upper-case changes.
func shape(s string) (digits, letters, switches, humps int) {
	var prev byte // 'd' digit, 'l' lower, 'u' upper, 0 other
	for i := 0; i < len(s); i++ {
		c := s[i]
		var kind byte
		switch {
		case c >= '0' && c <= '9':
			kind, digits = 'd', digits+1
		case c >= 'a' && c <= 'z':
			kind, letters = 'l', letters+1
		case c >= 'A' && c <= 'Z':
			kind, letters = 'u', letters+1
		}
		if (kind == 'd') != (prev == 'd') && kind != 0 && prev != 0 {
			switches++
		}
		if kind == 'u' && prev == 'l' {
			humps++
		}
		prev = kind
	}
	return digits, letters, switches, humps
}

// contentWords are the distinctive lower-case words of a text, by which one
// report is told from another.
func contentWords(text string) map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsFuncSeq(strings.ToLower(text), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if len(w) >= 4 && !genericWords[w] && !stopWords[w] {
			out[w] = true
		}
	}
	return out
}

func simpleName(t string) string {
	if i := strings.LastIndexAny(t, ".+"); i >= 0 {
		return t[i+1:]
	}
	return t
}

// camelWords splits an ASCII identifier into lower-case words, keeping
// acronyms whole: SQLTimeout is sql, timeout.
func camelWords(s string) []string {
	upper := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	lower := func(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }
	var out []string
	start := 0
	for i := 1; i <= len(s); i++ {
		boundary := i == len(s) || s[i] == '_' ||
			(upper(s[i]) && (lower(s[i-1]) || (i+1 < len(s) && lower(s[i+1]) && upper(s[i-1]))))
		if boundary {
			if w := strings.Trim(s[start:i], "_"); w != "" {
				out = append(out, strings.ToLower(w))
			}
			start = i
		}
	}
	return out
}

func equalWords(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func isLetters(w string) bool {
	for _, r := range w {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return w != ""
}
