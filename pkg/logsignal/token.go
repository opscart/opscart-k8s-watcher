package logsignal

import (
	"bytes"
	"regexp"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// TokenOperation is the operation label of a token acquisition, as
// investigation.DiagnoseToken and the excerpt sanitizer use it.
const TokenOperation = "acquire_token"

// Verdict is what token recognition concluded about one record.
type Verdict int

const (
	Unrelated Verdict = iota // not a token acquisition this application made and was refused with 401
	Signal                   // one complete record that reports exactly that
	Omitted                  // might be one, but cannot be classified safely
)

// TokenFailure is one recognized token acquisition rejected with HTTP 401.
// At is the kubelet line time, set by the scanners; Dependency is set only
// when the record names it in a field and the value is a safe label.
type TokenFailure struct {
	At         time.Time
	Status     int
	Expiry     investigation.Expiry
	Dependency string
}

// record is what recognition reads from one record. text is only the
// record's message-like values; statuses are the distinct HTTP statuses
// stated.
type record struct {
	text       string
	statuses   []int
	inbound    bool
	simulated  bool
	dependency string
}

// Token decides whether msg, one record without its kubelet timestamp,
// explicitly reports a failed token acquisition and states HTTP 401 itself.
// The 401 is the application's report. Nothing is inferred from neighboring
// records. A record that might be a token failure but cannot be classified
// safely (ambiguous operation, several or no statuses, malformed structure,
// a drill without a stated expiry) is Omitted.
func Token(msg []byte) (TokenFailure, Verdict) {
	if !containsToken(msg) {
		return TokenFailure{}, Unrelated
	}
	rec, ok := parseRecord(msg)
	if !ok {
		return TokenFailure{}, Omitted
	}
	switch {
	case rec.inbound:
		return TokenFailure{}, Unrelated // a request this application received
	case !acquisitionRE.MatchString(rec.text):
		return TokenFailure{}, Unrelated
	case successRE.MatchString(rec.text) || validationRE.MatchString(rec.text) || probeRE.MatchString(rec.text) || len(rec.statuses) != 1:
		return TokenFailure{}, Omitted // ambiguous operation or status
	case rec.statuses[0] != 401:
		return TokenFailure{}, Unrelated
	}
	expiry, ok := statedExpiry(rec.text, rec.simulated)
	if !ok {
		return TokenFailure{}, Omitted
	}
	return TokenFailure{Status: 401, Expiry: expiry, Dependency: rec.dependency}, Signal
}

// containsToken reports whether msg mentions "token" in any ASCII case,
// without copying the record.
func containsToken(msg []byte) bool {
	const word = "token"
	for i := 0; i+len(word) <= len(msg); i++ {
		j := 0
		for j < len(word) && msg[i+j]|0x20 == word[j] {
			j++
		}
		if j == len(word) {
			return true
		}
	}
	return false
}

func parseRecord(msg []byte) (record, bool) {
	trimmed := bytes.TrimSpace(msg)
	if prefix, rest, ok := bytes.Cut(trimmed, []byte(" ")); ok {
		switch strings.ToUpper(string(prefix)) {
		case "ERROR", "WARN", "WARNING", "INFO", "DEBUG", "FATAL", "TRACE":
			trimmed = bytes.TrimSpace(rest)
		}
	}
	if len(trimmed) > 0 && trimmed[0] == '{' {
		fields, ok := JSONFields(trimmed)
		if !ok {
			return record{}, false
		}
		return fieldRecord(fields), true
	}
	if fields, ok, malformed := LogfmtFields(trimmed); malformed {
		return record{}, false
	} else if ok {
		return fieldRecord(fields), true
	}
	text := string(trimmed)
	// Some loggers append a free-text diagnostic to a sequence of fields.
	// Only interpret a standalone operation field, never a token in a URL.
	if operationFieldRE.MatchString(text) {
		if strings.Count(strings.ToLower(text), "operation=") != 1 {
			return record{}, false
		}
		text = "acquire token " + text
	}
	rec := record{text: text, statuses: textStatuses(text, nil), inbound: inboundRE.MatchString(text)}
	if fields, ok := LeadingFields(string(trimmed)); ok && SafeLabel(fields["dependency"]) {
		rec.dependency = fields["dependency"]
	}
	return rec, true
}

// Keys read from structured records. Message keys hold the operation;
// status keys hold an HTTP status.
var (
	messageKeys = []string{"msg", "message", "event", "error", "err", "error_description",
		"description", "detail", "operation", "op", "action"}
	statusKeys = []string{"status", "status_code", "statuscode", "http_status", "httpstatus",
		"http.status_code", "response_status", "responsestatus", "code"}
	directionKeys = []string{"direction", "kind", "span.kind", "span_kind"}
	clientKeys    = []string{"remote_addr", "remoteaddr", "remote_ip", "client_ip", "clientip"}
	drillKeys     = []string{"simulated", "fault", "fault_injection", "chaos"}
)

// fieldRecord reads top-level scalar fields, keyed in lower case.
func fieldRecord(fields map[string]string) record {
	var texts []string
	for _, k := range messageKeys {
		if v, ok := fields[k]; ok {
			if (k == "operation" || k == "op" || k == "action") && strings.EqualFold(v, TokenOperation) {
				v = "acquire token"
			}
			texts = append(texts, v)
		}
	}
	rec := record{text: strings.Join(texts, " | ")}
	var statuses []int
	for _, k := range statusKeys {
		if code, ok := httpStatusValue(fields[k]); ok {
			statuses = appendStatus(statuses, code)
		}
	}
	rec.statuses = textStatuses(rec.text, statuses)
	for _, k := range directionKeys {
		switch strings.ToLower(fields[k]) {
		case "inbound", "incoming", "server":
			rec.inbound = true
		}
	}
	for _, k := range clientKeys {
		if fields[k] != "" {
			rec.inbound = true
		}
	}
	for _, k := range drillKeys {
		if v := strings.ToLower(fields[k]); v != "" && v != "false" && v != "0" && v != "none" {
			rec.simulated = true
		}
	}
	rec.inbound = rec.inbound || inboundRE.MatchString(rec.text)
	if SafeLabel(fields["dependency"]) {
		rec.dependency = fields["dependency"]
	}
	return rec
}

func httpStatusValue(v string) (int, bool) {
	if len(v) != 3 {
		return 0, false
	}
	code := 0
	for _, r := range v {
		if r < '0' || r > '9' {
			return 0, false
		}
		code = code*10 + int(r-'0')
	}
	return code, code >= 100 && code <= 599
}

func appendStatus(statuses []int, code int) []int {
	for _, s := range statuses {
		if s == code {
			return statuses
		}
	}
	return append(statuses, code)
}

// textStatuses adds the statuses a message states in words.
func textStatuses(text string, statuses []int) []int {
	for _, re := range []*regexp.Regexp{statusRE, statusPhraseRE} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if code, ok := httpStatusValue(m[1]); ok {
				statuses = appendStatus(statuses, code)
			}
		}
	}
	return statuses
}

var (
	acquisitionRE = regexp.MustCompile(`(?i)\b(?:acquir(?:e|es|ed|ing)|obtain(?:s|ed|ing)?|fetch(?:es|ed|ing)?|` +
		`retriev(?:e|es|ed|ing)|request(?:s|ed|ing)?|get(?:ting)?|refresh(?:es|ed|ing)?)\s+` +
		`(?:(?:an?|the|new)\s+)?(?:(?:access|oauth2?|bearer|id|aad|entra|identity|service)\s+)?token\b|` +
		`\btoken\s+(?:acquisition|request|fetch|retrieval|refresh|exchange)\b|\bacquiretoken`)
	validationRE = regexp.MustCompile(`(?i)\b(?:validat\w*|verif\w*|introspect\w*|invalid|malformed|missing)\s+` +
		`(?:the\s+)?(?:(?:access|bearer|id|jwt)\s+)?token\b|\btoken\s+(?:validation|verification|introspection)\b`)
	probeRE   = regexp.MustCompile(`(?i)\b(?:readiness|liveness|startup|probe)\b|/(?:healthz|readyz|livez|health|ready)\b`)
	inboundRE = regexp.MustCompile(`(?i)\b(?:inbound|incoming)\b|\brequest\s+from\b|\bclient\s+(?:ip|addr(?:ess)?)\b|` +
		`"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/`)
	statusRE = regexp.MustCompile(`(?i)\b(?:http\s+status(?:\s*code)?|status(?:\s*code)?|response\s+code|http)` +
		`\s*[:=]?\s*\(?(\d{3})\b`)
	statusPhraseRE = regexp.MustCompile(`(?i)\b(\d{3})\s+(?:unauthorized|forbidden|service\s+unavailable|` +
		`bad\s+request|internal\s+server\s+error)\b`)
	operationFieldRE = regexp.MustCompile(`(?i)(?:^|\s)operation=acquire_token(?:\s|$)`)
	successRE        = regexp.MustCompile(`(?i)\b(?:succeeded|successful|successfully|success)\b`)
)
