package main

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// The fixed forms and the names the policy recognizes in a failure excerpt
// (logsignal.ExcerptRules). Clients and databases print both at known places
// in their messages; elsewhere the general rules decide.

const programName = `psql|pg_dump|pg_restore|pg_isready|redis-cli|redis|mysql|mysqldump|mysqladmin|mongosh|mongodb|sqlcmd|sqlplus|postgres|postgresql|kafka|rabbitmq|amqp|etcd|grpc|nginx|envoy|kubectl|curl|wget`

// writtenAlias is a form of the policy's own in a line of the log, which
// has none to give.
var writtenAlias = regexp.MustCompile(`\[(?:CLUSTER|HOST|ID|IP|PATH|RESOURCE|SECRET|TYPE|USER)[_-][A-Z0-9]+\]`)

// aliasForm is an identifier's alias, see externalPolicy.alias.
var aliasForm = regexp.MustCompile(`\[[A-Z]+_[A-Z2-7]{16}\]`)

// fixedForms are, besides logsignal.DiagnosticCodes, the forms that name a
// product or the kubelet. Group 1 stays as it is printed. Every pattern
// admits only values of a closed set, so an application cannot have chosen
// one.
var fixedForms = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b((?:readiness|liveness|startup) probe)\b`),
	regexp.MustCompile(`(?i)\b(HTTP probe failed with statuscode: [1-5]\d\d)\b`),
	// The mounted service account credential by its fixed path, where the line
	// ends or says why it could not be read, and nothing else.
	regexp.MustCompile(`(/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/(?:token|ca\.crt|namespace)["']?(?:: (?i:permission denied|no such file or directory|is a directory))?)[.,;)]? *$`),
	regexp.MustCompile(`(?i)\b(keystore (?:was tampered with, or )?password was incorrect)`),
	regexp.MustCompile(`\b(E11000) duplicate key`),
	// What a logger prints at the head of a line: the process and thread as
	// nginx numbers them, klog's level and date. Elsewhere the same forms can
	// be an account or a clinical code.
	regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[[a-z]+\] (\d{1,7}#\d{1,7}):`),
	regexp.MustCompile(`^([EWIF](?:0[1-9]|1[0-2])(?:[0-2]\d|3[01])) \d{2}:\d{2}:\d{2}\.\d{6} +\d+ [\w-]+\.go:\d+\] `),
	// A client or component that prints its name before what it says.
	regexp.MustCompile(`^(?:(?:\[[^\]]*\]|\d[\d:.,TZ+-]*|(?i:trace|debug|info|warn|warning|error|fatal|critical)) +)*(` + programName + `): `),
}

func fixedDiagnostics(line string) []logsignal.Span {
	out := logsignal.DiagnosticCodes(line)
	for _, re := range fixedForms {
		for _, at := range re.FindAllStringSubmatchIndex(line, -1) {
			out = append(out, logsignal.Span{From: at[2], To: at[3], Text: line[at[2]:at[3]]})
		}
	}
	return out
}

// disclosedForms are the fixed forms and the aliases of a line that already
// passed the policy.
func disclosedForms(line string) []logsignal.Span {
	out := fixedDiagnostics(line)
	for _, at := range aliasForm.FindAllStringIndex(line, -1) {
		out = append(out, logsignal.Span{From: at[0], To: at[1], Text: line[at[0]:at[1]]})
	}
	return out
}

// namedForms are the places where a message names a user or a host, besides
// logsignal.RefusedLogins; group 1 is the name. The first form that finds a
// name decides what it is.
var namedForms = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"USER", regexp.MustCompile(`(?i)\b(?:user|username|login) ["']([^"'\s@\[]{1,64})["']`)},
	{"HOST", regexp.MustCompile(`(?i)\b(?:server(?: at)?|host(?: name)?) ["']([^"'\s@\[]{1,253})["']`)},
	{"HOST", regexp.MustCompile(`(?i)\b(?:connect(?:ing|ion|ed)? to|dial tcp|dial udp|reach|lookup) ([a-z0-9][\w.-]{0,252}):\d{1,5}\b`)},
	{"HOST", regexp.MustCompile(`["']@["']([^"'\s@\[]{1,253})["']`)},                                            // MySQL's 'user'@'host'
	{"HOST", regexp.MustCompile(`(?i)(?:^|[\s(\[=])([a-z0-9][\w.-]{0,252})/(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b`)}, // the JVM's host/address:port
	{"ID", regexp.MustCompile(`\b(arn:[\w-]*:[\w-]*:[\w-]*:\d*:[^\s"',;)]*[^\s"',;).:])`)},
}

var (
	// loginField is the label of a login in a connection string. Its value
	// is judged on its own.
	loginField = regexp.MustCompile(`(?i);\s*(username|user id|uid)=`)
	// addressText is what may be an IP address, with its zone.
	addressText = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}:[0-9a-fA-F:]*:[0-9a-fA-F:.]*(?:%\w+)?`)
)

// named replaces the names a line states with what stands for them.
func (p externalPolicy) named(line string) []logsignal.Span {
	var out []logsignal.Span
	add := func(from, to int, text string) {
		for _, s := range out {
			if from < s.To && s.From < to {
				return
			}
		}
		out = append(out, logsignal.Span{From: from, To: to, Text: text})
	}
	for _, s := range p.secrets.spans(line) {
		add(s.From, s.To, s.Text)
	}
	for _, at := range networkURL.FindAllStringIndex(line, -1) {
		url := line[at[0]:at[1]]
		if host := urlHost(url); host != "" && !strings.ContainsAny(host, "[]") {
			add(at[0], at[1], p.address(url))
		}
	}
	for _, login := range logsignal.RefusedLogins(line) {
		if _, err := netip.ParseAddr(login.Text); err != nil {
			add(login.From, login.To, p.user(login.Text, true))
		}
	}
	for _, f := range namedForms {
		for _, at := range f.re.FindAllStringSubmatchIndex(line, -1) {
			value := line[at[2]:at[3]]
			switch _, err := netip.ParseAddr(value); {
			case err == nil: // found below
			case f.kind == "HOST":
				add(at[2], at[3], p.host(value))
			case f.kind == "ID":
				add(at[2], at[3], p.alias("ID", value))
			default:
				add(at[2], at[3], p.user(value, false))
			}
		}
	}
	for _, at := range loginField.FindAllStringSubmatchIndex(line, -1) {
		add(at[2], at[3], line[at[2]:at[3]])
	}
	for _, a := range addresses(line) {
		from, to := a.from, a.to
		if from > 0 && line[from-1] == '[' && strings.HasPrefix(line[to:], "]") {
			from, to = from-1, to+1 // the alias has brackets of its own
		}
		add(from, to, p.alias("IP", a.addr.String()))
	}
	for _, at := range machineID.FindAllStringIndex(line, -1) {
		if !partOfWord(line[:at[0]], line[at[1]:]) {
			add(at[0], at[1], p.alias("ID", line[at[0]:at[1]]))
		}
	}
	for _, at := range writtenAlias.FindAllStringIndex(line, -1) {
		add(at[0], at[1], "[REDACTED]")
	}
	for _, s := range p.settingNames(line) {
		add(s.From, s.To, s.Text)
	}
	if !logsignal.NamesCredential(line) {
		for _, at := range unspacedRun.FindAllStringIndex(line, -1) {
			add(at[0], at[1], p.words().unspaced(line[at[0]:at[1]]))
		}
	}
	return out
}

type lineAddress struct {
	from, to int
	addr     netip.Addr
}

func addresses(line string) []lineAddress {
	var out []lineAddress
	for _, at := range addressText.FindAllStringIndex(line, -1) {
		value := strings.TrimRight(line[at[0]:at[1]], ".")
		if !strings.HasSuffix(value, "::") {
			value = strings.TrimSuffix(value, ":")
		}
		end := at[0] + len(value)
		if addr, err := netip.ParseAddr(value); err == nil && value != "::" && !partOfWord(line[:at[0]], line[end:]) {
			out = append(out, lineAddress{at[0], end, addr})
		}
	}
	return out
}

// showsAddress is the last check of an excerpt: whatever produced it, no
// complete address is sent.
func showsAddress(body string) bool { return len(addresses(body)) > 0 }

// partOfWord reports text between before and after that is a piece of a
// longer word, as a version or a C++ name has them.
func partOfWord(before, after string) bool {
	letter := func(b byte) bool { return b == '_' || b >= '0' && b <= '9' || b|32 >= 'a' && b|32 <= 'z' }
	if n := len(before); n > 0 && (letter(before[n-1]) || before[n-1] == '.' || before[n-1] == ':') {
		return true
	}
	return after != "" && (letter(after[0]) || after[0] == '.' && len(after) > 1 && letter(after[1]))
}
