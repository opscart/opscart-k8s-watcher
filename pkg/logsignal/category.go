package logsignal

import (
	"bufio"
	"bytes"
	"regexp"
)

// Category is one of the fixed, OpsCart-controlled diagnostic signal
// categories. This vocabulary is exhaustive and frozen: Categories must never
// emit a category outside this list, and nothing outside this list may be
// added without revisiting the frozen design it implements.
type Category string

const (
	TokenHTTP401          Category = "token_acquisition_http_401"
	CredentialExpired     Category = "credential_expired_reported"
	Panic                 Category = "panic"
	FatalError            Category = "fatal_error"
	UncaughtException     Category = "uncaught_exception"
	DependencyTimeout     Category = "dependency_timeout"
	DNSFailure            Category = "dns_failure"
	ConnectionRefused     Category = "connection_refused"
	ConnectionReset       Category = "connection_reset"
	TLSFailure            Category = "tls_failure"
	AuthenticationFailure Category = "authentication_failure"
	AuthorizationFailure  Category = "authorization_failure"
	ConfigurationError    Category = "configuration_error"
	OutOfMemory           Category = "out_of_memory_signal"
	DiskFull              Category = "disk_full"
	ProcessTermination    Category = "process_termination"
	ApplicationStartup    Category = "application_startup_complete"
	ServerStartup         Category = "server_startup"
	GracefulShutdown      Category = "graceful_shutdown"
	SeverityError         Category = "severity_error"
	SeverityWarning       Category = "severity_warning"
	UnknownErrorMarker    Category = "unknown_error_marker"
)

// CategoryOrder is the fixed, deterministic output order for every safe
// preview and evidence representation built from category counts.
var CategoryOrder = []Category{
	TokenHTTP401, CredentialExpired, Panic, FatalError, UncaughtException,
	DependencyTimeout, DNSFailure, ConnectionRefused,
	ConnectionReset, TLSFailure, AuthenticationFailure,
	AuthorizationFailure, ConfigurationError, OutOfMemory,
	DiskFull, ProcessTermination,
	ApplicationStartup, ServerStartup, GracefulShutdown,
	SeverityError, SeverityWarning, UnknownErrorMarker,
}

// categoryKeywords is the fixed, lowercase keyword vocabulary a line is
// tested against. A line may match more than one category. This is a
// deliberately simple substring classifier: it produces integer counters and
// never extracts or reproduces any part of the matched line.
var categoryKeywords = map[Category][]string{
	Panic:                 {"panic"},
	FatalError:            {"fatal error", "fatal:"},
	UncaughtException:     {"uncaught exception", "unhandled exception"},
	DependencyTimeout:     {"timeout", "timed out"},
	DNSFailure:            {"no such host", "dns resolution failed", "nxdomain", "could not resolve host"},
	ConnectionRefused:     {"connection refused"},
	ConnectionReset:       {"connection reset"},
	TLSFailure:            {"tls handshake", "ssl handshake", "certificate verify failed", "x509:"},
	AuthenticationFailure: {"authentication failed", "invalid credentials", "401 unauthorized", "login failed"},
	AuthorizationFailure:  {"permission denied", "403 forbidden", "access denied", "not authorized"},
	ConfigurationError:    {"configuration error", "invalid configuration", "missing required config", "config validation failed"},
	OutOfMemory:           {"out of memory", "cannot allocate memory", "oomkilled", "oom-killer"},
	DiskFull:              {"no space left on device", "disk full", "disk quota exceeded"},
	ProcessTermination:    {"sigkill", "sigterm", "signal: killed", "signal: terminated"},
}

// A generic marker must be a standalone message word. This deliberately
// excludes class, bean, method, and channel names such as ExampleErrorSink
// and error-channel.
var genericErrorMarker = regexp.MustCompile(`(?:^|[\s:([{])(?:error|exception|failure|failed)(?:$|[\s:,;!?)}\]])`)

// The counted token rule is the line-level structured form: an
// operation=acquire_token field and a status=401 field on one lowercased
// line. It counts; Token is the stricter recognizer that diagnoses.
var (
	tokenOperationField = regexp.MustCompile(`(?:^|\s)operation=acquire_token(?:\s|$)`)
	tokenStatusField    = regexp.MustCompile(`(?:^|\s)status=401(?:\s|$)`)
)

// Categories inspects data line by line and returns only fixed category
// counters, each capped at limit, and the number of lines inspected: never a
// line, a captured substring or any other value derived from the content.
func Categories(data []byte, limit int) (map[Category]int, int) {
	linesInspected := 0
	counts := make(map[Category]int, len(CategoryOrder))
	increment := func(c Category) {
		if counts[c] < limit {
			counts[c]++
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), len(data)+1)
	for scanner.Scan() {
		linesInspected++
		line := bytes.ToLower(scanner.Bytes())
		matched := false
		if bytes.Contains(line, []byte("operation=acquire_token")) && tokenOperationField.Match(line) && tokenStatusField.Match(line) {
			increment(TokenHTTP401)
			if lineSecretExpiry(line) {
				increment(CredentialExpired)
			}
			matched = true
		}
		for _, category := range lifecycle(line) {
			increment(category)
			matched = true
		}
		switch structuredSeverity(line) {
		case severityError:
			increment(SeverityError)
			matched = true
		case severityWarning:
			increment(SeverityWarning)
			matched = true
		}
		for category, keywords := range categoryKeywords {
			for _, keyword := range keywords {
				if bytes.Contains(line, []byte(keyword)) {
					increment(category)
					matched = true
					break
				}
			}
		}
		if matched {
			continue
		}
		if genericErrorMarker.Match(line) {
			increment(UnknownErrorMarker)
		}
	}
	return counts, linesInspected
}

// lineSecretExpiry reports a detail field, at the line start or after
// whitespace, whose value through the end of the line is the expiry error
// SecretExpiry recognizes as real. A simulated one is not counted: the
// category says that the application reported an expiry.
func lineSecretExpiry(line []byte) bool {
	const key = "detail="
	for i := 0; ; {
		j := bytes.Index(line[i:], []byte(key))
		if j < 0 {
			return false
		}
		j += i
		if j == 0 || isSpace(line[j-1]) {
			if m := secretExpired.FindSubmatch(line[j+len(key):]); m != nil && m[1] == nil {
				return true
			}
		}
		i = j + 1
	}
}

// isSpace is the regexp \s class.
func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}
