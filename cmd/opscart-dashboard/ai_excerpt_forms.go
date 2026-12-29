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

// aliasForm is an identifier's alias, see externalPolicy.alias.
var aliasForm = regexp.MustCompile(`\[[A-Z]+_[A-Z2-7]{16}\]`)

// fixedForms keep group 1 as it is printed. Every pattern admits only values
// of a closed set or of a published code format, so an application cannot
// have chosen one.
var fixedForms = []struct {
	re    *regexp.Regexp
	valid func(string) bool
}{
	{regexp.MustCompile(`\b(SQL ?(?i:state)[:=]? ?[\[(]?[0-9A-Z]{5}\b[\])]?)`), func(s string) bool {
		s = strings.TrimRight(s, "])")
		return sqlState.MatchString(s[len(s)-5:])
	}},
	{regexp.MustCompile(`\bERROR (\d{4} \([0-9A-Z]{5}\))`), func(s string) bool { return sqlState.MatchString(s[6:11]) }},
	// States no other text spells, printed without their label.
	{regexp.MustCompile(`\b(28P01|3D000|3F000|42P01|42P07|40P01|55P03|57P0[123]|22P02|25P02|08P01|XX000)\b`), nil},
	{regexp.MustCompile(`\b((?:ORA|TNS|PLS|DRCP)-\d{5})\b`), nil},
	{regexp.MustCompile(`(?:Exception|Error) (\(0x8[0-9A-Fa-f]{7}\))`), nil}, // HRESULT
	{regexp.MustCompile(`(?i)\b(?:http(?:/\d(?:\.\d)?)?(?: status)?(?: code)?|status(?: code)?|(?:endpoint|server|api|upstream|gateway) returned|responded with)[ :=]+([45]\d\d)\b`), nil},
	{regexp.MustCompile(`(?i)\b((?:readiness|liveness|startup) probe)\b`), nil},
	// The kubelet's own words, and Redis's about a missing password.
	{regexp.MustCompile(`(?i)\b(HTTP probe failed with statuscode: [1-5]\d\d)\b`), nil},
	{regexp.MustCompile(`(AUTH <password> called without any password configured for the default user)`), nil},
	{regexp.MustCompile(`(\(using password: (?:YES|NO)\))`), nil},
	{regexp.MustCompile(`(invalid username/password; logon denied|WRONGPASS invalid username-password pair or user is disabled|NOAUTH Authentication required|Check that the hostname and port are correct)`), nil},
	// The mounted service account credential by its fixed path, where the line
	// ends or says why it could not be read, and nothing else.
	{regexp.MustCompile(`(/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/(?:token|ca\.crt|namespace)["']?(?:: (?i:permission denied|no such file or directory|is a directory))?)[.,;)]? *$`), nil},
	// A client or component that prints its name before what it says.
	{regexp.MustCompile(`^(?:(?:\[[^\]]*\]|\d[\d:.,TZ+-]*|(?i:trace|debug|info|warn|warning|error|fatal|critical)) +)*(` + programName + `): `), nil},
}

// sqlState is a state of a class the standard or a common server defines.
var sqlState = regexp.MustCompile(`^(?:0[0-3]|08|0[9ABFLPZ]|2[0-8]|2[BDF]|3[489]|3[BDF]|4[0245]|5[34578]|72|F0|H[VY]|IM|P0|S0|XX)(?:\d\d[0-9A-Z]|[PS]\d\d)$`)

func fixedDiagnostics(line string) []logsignal.Span {
	var out []logsignal.Span
	for _, f := range fixedForms {
		for _, at := range f.re.FindAllStringSubmatchIndex(line, -1) {
			if text := line[at[2]:at[3]]; f.valid == nil || f.valid(text) {
				out = append(out, logsignal.Span{From: at[2], To: at[3], Text: text})
			}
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

// namedForms are the places where a message names a login or a host; group 1
// is the name. The first form that finds a name decides what it is.
var namedForms = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"LOGIN", regexp.MustCompile(`(?i)\b(?:authentication|login|logon|access|connection|permission) (?:has )?(?:failed|denied|rejected|refused) for (?:the )?(?:user|role|login) ["']([^"'\s@\[]{1,64})["']`)},
	{"LOGIN", regexp.MustCompile(`(?i)\bno pg_hba\.conf entry for [^,]{1,80}, user ["']([^"'\s@\[]{1,64})["']`)},
	{"LOGIN", regexp.MustCompile(`(?i)\brole ["']([^"'\s@\[]{1,64})["'] (?:does not exist|is not permitted to log ?in)`)},
	{"LOGIN", regexp.MustCompile(`(?i)(?:^|[;\s"'])(?:host|server|data source|address)=[^;]+;(?:[^;]+;){0,8}?\s*(?:username|user id|uid|user)=([^;"'\s@\[]{1,64})(?:;|$)`)},
	{"USER", regexp.MustCompile(`(?i)\b(?:user|username|login) ["']([^"'\s@\[]{1,64})["']`)},
	{"HOST", regexp.MustCompile(`(?i)\b(?:server(?: at)?|host(?: name)?) ["']([^"'\s@\[]{1,253})["']`)},
	{"HOST", regexp.MustCompile(`(?i)\b(?:connect(?:ing|ion|ed)? to|dial tcp|dial udp|reach|lookup) ([a-z0-9][\w.-]{0,252}):\d{1,5}\b`)},
	{"HOST", regexp.MustCompile(`["']@["']([^"'\s@\[]{1,253})["']`)}, // MySQL's 'user'@'host'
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
	for _, at := range networkURL.FindAllStringIndex(line, -1) {
		url := line[at[0]:at[1]]
		if host := urlHost(url); host != "" && !strings.ContainsAny(host, "[]") {
			add(at[0], at[1], p.address(url))
		}
	}
	for _, f := range namedForms {
		for _, at := range f.re.FindAllStringSubmatchIndex(line, -1) {
			value := line[at[2]:at[3]]
			switch _, err := netip.ParseAddr(value); {
			case err == nil: // found below
			case f.kind == "HOST":
				add(at[2], at[3], p.host(value))
			default:
				add(at[2], at[3], p.user(value, f.kind == "LOGIN"))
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
