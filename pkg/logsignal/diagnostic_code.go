package logsignal

import "regexp"

// What a client or server prints in a fixed form says why something failed
// and holds nothing an application chose, although a rule that reads it as
// prose may take it for a credential: a state such as 28P01 looks generated,
// and a refused login has the word "password" beside it.

// diagnosticForms keep group 1 as it is printed. Every pattern admits only
// values of a closed set or of a published code format.
var diagnosticForms = []struct {
	re    *regexp.Regexp
	valid func(string) bool
}{
	{regexp.MustCompile(`\b(SQL ?(?i:state)[:=]? ?[\[(]?[0-9A-Z]{5}\b[\])]?)`), func(s string) bool {
		if last := s[len(s)-1]; last == ']' || last == ')' {
			s = s[:len(s)-1]
		}
		return sqlState.MatchString(s[len(s)-5:])
	}},
	{regexp.MustCompile(`(?:^|\b(?i:error):? )(\d{4} \([0-9A-Z]{5}\))`), func(s string) bool { return sqlState.MatchString(s[6:11]) }},
	// States no other text spells, printed without their label.
	{regexp.MustCompile(`\b(28P01|3D000|3F000|42P01|42P07|40P01|55P03|57P0[123]|22P02|25P02|08P01|XX000)\b`), nil},
	{regexp.MustCompile(`\b((?:ORA|TNS|PLS|DRCP)-\d{5})\b`), nil},
	{regexp.MustCompile(`(?:Exception|Error) (\(0x8[0-9A-Fa-f]{7}\))`), nil}, // HRESULT
	{regexp.MustCompile(`(?i)\b(?:http(?:/\d(?:\.\d)?)?(?: status)?(?: code)?|status(?: code)?|(?:endpoint|server|api|upstream|gateway) returned|responded with)[ :=]+([45]\d\d)\b`), nil},
	{regexp.MustCompile(`(\(using password: (?:YES|NO)\))`), nil},
	{regexp.MustCompile(`(invalid username/password; logon denied|WRONGPASS invalid username-password pair or user is disabled|NOAUTH Authentication required|Check that the hostname and port are correct)`), nil},
	{regexp.MustCompile(`(AUTH <password> called without any password configured for the default user)`), nil},
}

// sqlState is a state of a class the standard or a common server defines.
var sqlState = regexp.MustCompile(`^(?:0[0-3]|08|0[9ABFLPZ]|2[0-8]|2[BDF]|3[489]|3[BDF]|4[0245]|5[34578]|72|F0|H[VY]|IM|P0|S0|XX)(?:\d\d[0-9A-Z]|[PS]\d\d)$`)

// DiagnosticCodes finds the codes and fixed phrases of line.
func DiagnosticCodes(line string) []Span {
	var out []Span
	for _, f := range diagnosticForms {
		for _, at := range f.re.FindAllStringSubmatchIndex(line, -1) {
			if text := line[at[2]:at[3]]; f.valid == nil || f.valid(text) {
				out = append(out, Span{From: at[2], To: at[3], Text: text})
			}
		}
	}
	return out
}

// loginForms are the places where a database or service names the login it
// refused; group 1 is the name.
var loginForms = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:authentication|login|logon|access|connection|permission) (?:has )?(?:failed|denied|rejected|refused) for (?:the )?(?:user|role|login) \\?["']([^"'\\\s@\[]{1,64})\\?["']`),
	regexp.MustCompile(`(?i)\bno pg_hba\.conf entry for [^,]{1,80}, user ["']([^"'\s@\[]{1,64})["']`),
	regexp.MustCompile(`(?i)\brole ["']([^"'\s@\[]{1,64})["'] (?:does not exist|is not permitted to log ?in)`),
	regexp.MustCompile(`(?i)(?:^|[;\s"'])(?:host|server|data source|address)=[^;]+;(?:[^;]+;){0,8}?\s*(?:username|user id|uid|user)=([^;"'\s@\[]{1,64})(?:;|$)`),
}

// RefusedLogins finds the names of logins that line says were refused.
func RefusedLogins(line string) []Span {
	var out []Span
	for _, re := range loginForms {
		for _, at := range re.FindAllStringSubmatchIndex(line, -1) {
			out = append(out, Span{From: at[2], To: at[3], Text: line[at[2]:at[3]]})
		}
	}
	return out
}

const objectWord = `[a-z0-9](?:[a-z0-9.-]{0,120}[a-z0-9])?`

// objectForms are the places where the cluster's own messages name an
// object; group 1 is the name. A Secret's name counts only where the
// message says what is wrong with the object.
var objectForms = []*regexp.Regexp{
	regexp.MustCompile(`\b(?i:in namespace|namespace) ["']?(` + objectWord + `)(?:["'.,;:)\s]|$)`),
	regexp.MustCompile(`\b(?i:configmap|deployment|statefulset|daemonset|replicaset|cronjob|job|pod|node|service|serviceaccount|persistentvolumeclaim|ingress) ["']?([a-z0-9]+(?:-[a-z0-9]+)+)(?:["'.,;:)\s]|$)`),
	regexp.MustCompile(`\b(?i:secrets?) ["']?(` + objectWord + `(?:/` + objectWord + `)?)["']? (?:(?:was |is )?(?:not found|forbidden|missing)|does not exist)`),
}

// loginHost is what stands between a login and its host, both quoted.
var loginHost = regexp.MustCompile(`["'](@)["']`)

// localNames finds in a message the names an operator needs to act on it. It
// serves text that stays with the operator only.
func (s *Sanitizer) localNames(line string) []Span {
	out := DiagnosticCodes(line)
	for _, login := range RefusedLogins(line) {
		if s.login != nil && s.login(login.Text) {
			out = append(out, login)
		}
	}
	for _, re := range objectForms {
		for _, at := range re.FindAllStringSubmatchIndex(line, -1) {
			if name := line[at[2]:at[3]]; !generated(name) && secretNounWord.FindString(name) != name {
				out = append(out, Span{From: at[2], To: at[3], Text: name})
			}
		}
	}
	for _, at := range loginHost.FindAllStringSubmatchIndex(line, -1) {
		out = append(out, Span{From: at[2], To: at[3], Text: "@"})
	}
	return out
}

// release is release with those names kept. text has its credentials masked.
func (s *Sanitizer) release(text string, as standing) string {
	var h holder
	return h.restore(release(h.take(free(text), s.localNames), as))
}
