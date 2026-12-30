package main

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Paths and addresses. A route or a file name says what failed, so a path is
// kept and only the parts of it that identify someone or something are
// replaced, each on its own.

var (
	// linePath is a path at the start of a word. A URL's path follows its host.
	linePath  = regexp.MustCompile(`(^|[\s"'=(,])((?:/[\w.@+~%*-]+)+)`)
	probePath = regexp.MustCompile(`^(?:/[\w.~-]+)*/?$`)
	versioned = regexp.MustCompile(`^(?:v\d{1,3}(?:(?:alpha|beta)\d{1,2})?|\d{1,3})$`)
	longDigit = regexp.MustCompile(`^\d{4,}$`)
	// pathFile is a file by its type, within a path. bareFile is one that
	// stands alone, where some of those endings could be a domain's.
	pathFile = regexp.MustCompile(`(?i)^[\w+-]+\.(?:ya?ml|json|xml|toml|ini|conf|cfg|cnf|properties|env|txt|log|out|sql|crt|cer|pem|key|csr|p12|pfx|jks|sock|pid|lock|db|sh|py|js|rb|jar|war|dll|so|exe|html?|d)$`)
	bareFile = regexp.MustCompile(`(?i)^(?:[\w-]+\.(?:ya?ml|json|xml|toml|conf|cfg|crt|cer|pem|csr|jks|pfx)|(?:application|bootstrap|log4j2?|logging|server|gradle)(?:-\w+)?\.properties)$`)
)

var (
	// personSegment and secretSegment are followed by whom a route concerns
	// or by a value that grants access, unless it is one of a route's own words.
	personSegment = regexp.MustCompile(`^(?:user|customers?|accounts?|members?|people|persons?|patients?|employees?|profiles?|contacts?|owners?|authors?|by-(?:email|name|user))$`)
	secretSegment = regexp.MustCompile(`^(?:tokens?|secret|password|passwd|api-?keys?|key|session|invites?|invitations?|otp|magic-?links?|credentials?|(?:reset|forgot|verify|confirm|activate|change)(?:-(?:password|email|account|token))?)$`)
	routeWord     = regexp.MustCompile(`(?i)^(?:v\d{1,3}(?:(?:alpha|beta)\d{1,2})?|health|healthz|ready|readyz|live|livez|status|metrics|search|count|list|new|login|logout|me|self|current|refresh|revoke|validate|verify|introspect|rotate|request|reset|confirm|callback|password|email|token|tokens|api|orders)$`)
)

// segment is one part of a path after prev. In an address only words that
// name nothing in particular stay; a local path or a probe's route keeps
// ordinary names.
func (p externalPolicy) segment(prev, s string, address bool) string {
	prev = strings.ToLower(prev)
	switch {
	case s == "", aliasForm.MatchString(s):
		return s
	case p.protected[strings.ToLower(s)] != "":
		return p.alias(p.protected[strings.ToLower(s)], s)
	case prev == "home" || prev == "users" || strings.Contains(s, "@"):
		return p.alias("USER", s)
	case personSegment.MatchString(prev) && !routeWord.MatchString(s):
		return p.alias("USER", s)
	case secretSegment.MatchString(prev) && !routeWord.MatchString(s) && !pathFile.MatchString(s):
		return p.alias("PATH", s)
	case machineID.MatchString(s) || longDigit.MatchString(s):
		return p.alias("ID", s)
	case (prev == "mnt" || prev == "media" || prev == "volumes") && !logsignal.PlainWord(s),
		address && !versioned.MatchString(s) && !logsignal.PlainWord(s):
		return p.alias("PATH", s)
	}
	return s
}

func (p externalPolicy) path(path string, address bool) string {
	parts := strings.Split(path, "/")
	prev := ""
	for i, s := range parts {
		parts[i], prev = p.segment(prev, s, address), s
	}
	return strings.Join(parts, "/")
}

// probe is a probe's route from the pod's specification. One with anything
// but plain segments is replaced whole.
func (p externalPolicy) probe(path string) string {
	if !probePath.MatchString(path) || logsignal.Disclose(path, nil) != path {
		return p.alias("PATH", path)
	}
	for _, s := range strings.Split(path, "/") {
		if sensitiveName.MatchString(s) || strings.Contains(s, ".") && !pathFile.MatchString(s) {
			return p.alias("PATH", path)
		}
	}
	return p.path(path, false)
}

// address is an absolute URL without its user information and query.
func (p externalPolicy) address(url string) string {
	scheme, rest, _ := strings.Cut(url, "://")
	end := strings.TrimRight(rest, ".,;:!?")
	tail := rest[len(end):]
	host := urlHost(url)
	authority, path := end, ""
	if i := strings.IndexAny(end, "/?#"); i >= 0 {
		authority, path = end[:i], end[i:]
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	authority = authority[strings.LastIndexByte(authority, '@')+1:]
	port := ""
	if i := strings.LastIndexByte(authority, ':'); i >= 0 && numericPort.MatchString(authority[i+1:]) {
		port = authority[i:]
	}
	if cloudPathID.MatchString(path) {
		path = "" // names provider resources one after another
	}
	shown := "[" + host + "]"
	if !aliasForm.MatchString(shown) {
		shown = p.host(host)
	}
	return scheme + "://" + shown + port + p.path(path, true) + tail
}

// personal reports a line that names a person or states personal data. A
// label followed by a word that only describes a failure names nobody.
func (p externalPolicy) personal(line string) bool {
	line = aliasedLogin.ReplaceAllString(line, "$1 $2")
	for _, at := range personalData.FindAllStringIndex(line, -1) {
		match, rest := line[at[0]:at[1]], line[at[1]:]
		if strings.Contains(match, "@") {
			return true
		}
		if loc := aliasForm.FindStringIndex(strings.TrimLeft(rest, " ")); loc != nil && loc[0] == 0 {
			continue
		}
		if strings.HasSuffix(match, "=") || !describes(rest) {
			return true
		}
	}
	return false
}

// aliasedLogin is MySQL's 'user'@'host' when both have an alias.
var aliasedLogin = regexp.MustCompile(`(` + aliasForm.String() + `)["']?@["']?(` + aliasForm.String() + `)`)

// describing words follow "tenant", "user:" or "server:" in a sentence about
// it and are not its name.
var describing = regexp.MustCompile(`^\s*(?:not|no|is|was|has|had|does|did|cannot|could|must|required|missing|found|unknown|invalid|unavailable|unreachable|unauthorized|disabled|expired|locked|closed|refused|rejected|denied|failed|failure|error|timeout|timed|connection|connect|lookup|service|already|and|or|for|in|on|to|with)(?:[\s.,;:!]|$)`)

func describes(text string) bool { return describing.MatchString(text) }
