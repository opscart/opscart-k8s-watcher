package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Local classification of one current log read. It runs in the dashboard
// process with AI disabled or enabled alike and sends nothing anywhere.
//
// Every line of a read requested with timestamps starts with the kubelet's
// RFC 3339 timestamp. That is the only line time used: never the
// application's own time field, the attempt or the scan. A line without a
// valid timestamp is malformed and omitted, so no signal ever carries an
// invented time.
//
// A signal is one complete record that explicitly reports a failed token
// acquisition and states HTTP 401 itself. The 401 is the application's
// report. Expiry is set only when the same record says the credential
// expired, and stays simulated when the record marks a fault drill. Nothing
// is inferred from neighboring records. A record that might be a token
// failure but cannot be classified safely (ambiguous operation, several or
// no statuses, malformed structure, a cut or over-long line) is counted as
// omitted, as are signals beyond readinessMaxSignals: coverage is partial.
// No text, excerpt, URL or identifier from a record is retained.
const readinessMaxLine = 16 << 10

type logScan struct {
	signals []logSignal
	omitted int
	bytes   int64
	err     error // a read error other than the end of the bounded stream
}

type verdict int

const (
	recordUnrelated verdict = iota
	recordSignal
	recordOmitted
)

// classifyLog reads r to its end. Memory is bounded by the line buffer and
// the signal cap, whatever the stream's length.
func classifyLog(r io.Reader) logScan { return classifyLogAt(r, time.Time{}) }

func classifyLogAt(r io.Reader, cutoff time.Time) logScan {
	var s logScan
	br := bufio.NewReaderSize(&countReader{r: r, n: &s.bytes}, readinessMaxLine)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			s.omitted++ // too long to classify
			if err = discardLine(br); err == nil {
				continue
			}
			line = nil
		}
		if err == nil {
			s.record(line[:len(line)-1], cutoff)
			continue
		}
		if len(line) > 0 {
			s.omitted++ // a partial line: the cap, the stream end or a failure cut it
		}
		if err != io.EOF {
			s.err = err
		}
		return s
	}
}

func discardLine(br *bufio.Reader) error {
	for {
		_, err := br.ReadSlice('\n')
		if !errors.Is(err, bufio.ErrBufferFull) {
			return err
		}
	}
}

type countReader struct {
	r io.Reader
	n *int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += int64(n)
	return n, err
}

func (s *logScan) record(line []byte, cutoff time.Time) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	at, msg, ok := splitTimestamp(line)
	if !ok {
		s.omitted++
		return
	}
	signal, v := classifyRecord(msg)
	switch {
	case v == recordSignal && len(s.signals) < readinessMaxSignals:
		signal.lineAt = at
		s.signals = append(s.signals, signal)
	case v == recordSignal:
		// Keep the newest eligible records even when older errors flood the log.
		// Late records never displace usable evidence. Each eviction is reported.
		s.omitted++
		if !cutoff.IsZero() && at.After(cutoff) {
			return
		}
		oldest := 0
		for i, prior := range s.signals {
			if !cutoff.IsZero() && prior.lineAt.After(cutoff) {
				signal.lineAt = at
				s.signals[i] = signal
				return
			}
			if prior.lineAt.Before(s.signals[oldest].lineAt) {
				oldest = i
			}
		}
		if at.After(s.signals[oldest].lineAt) {
			signal.lineAt = at
			s.signals[oldest] = signal
		}
	case v != recordUnrelated:
		s.omitted++
	}
}

// splitTimestamp separates the kubelet timestamp from the record.
func splitTimestamp(line []byte) (time.Time, []byte, bool) {
	cut := bytes.IndexByte(line, ' ')
	if cut <= 0 || cut > len("2006-01-02T15:04:05.999999999-07:00") {
		return time.Time{}, nil, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(line[:cut]))
	if err != nil {
		return time.Time{}, nil, false
	}
	return at.UTC(), line[cut+1:], true
}

// record is what classification reads from one record. text is only the
// record's message-like values; statuses are distinct HTTP statuses stated.
type record struct {
	text      string
	statuses  []int
	inbound   bool
	simulated bool
}

func classifyRecord(msg []byte) (logSignal, verdict) {
	if !containsToken(msg) {
		return logSignal{}, recordUnrelated
	}
	rec, ok := parseRecord(msg)
	if !ok {
		return logSignal{}, recordOmitted
	}
	switch {
	case rec.inbound:
		return logSignal{}, recordUnrelated // a request this application received
	case !acquisitionRE.MatchString(rec.text):
		return logSignal{}, recordUnrelated
	case successRE.MatchString(rec.text) || validationRE.MatchString(rec.text) || probeRE.MatchString(rec.text) || len(rec.statuses) != 1:
		return logSignal{}, recordOmitted // ambiguous operation or status
	case rec.statuses[0] != 401:
		return logSignal{}, recordUnrelated
	}
	expiry := investigation.ExpiryNone
	if expiredRE.MatchString(rec.text) && !notExpiredRE.MatchString(rec.text) && !uncertainRE.MatchString(rec.text) {
		expiry = investigation.ExpiryReported
	}
	if rec.simulated || simulatedRE.MatchString(rec.text) {
		if expiry == investigation.ExpiryNone {
			return logSignal{}, recordOmitted // a drill without a stated expiry
		}
		expiry = investigation.ExpirySimulated
	}
	return logSignal{kind: investigation.KindTokenFailure, status: 401, expiry: expiry}, recordSignal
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
		fields, ok := jsonFields(trimmed)
		if !ok {
			return record{}, false
		}
		return fieldRecord(fields), true
	}
	if fields, ok, malformed := logfmtFields(trimmed); malformed {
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
	return record{text: text, statuses: textStatuses(text, nil),
		inbound: inboundRE.MatchString(text)}, true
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
			if (k == "operation" || k == "op" || k == "action") && strings.EqualFold(v, "acquire_token") {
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
	uncertainRE      = regexp.MustCompile(`(?i)\b(?:maybe|might|possibly|suspected|perhaps|unlikely|unknown)\b|expired\s*\?`)
	expiredRE        = regexp.MustCompile(`(?i)\b(?:secrets?|credentials?|tokens?|certificates?|passwords?)\s+(?:(?:is|has|have|are)\s+)?expired\b`)
	notExpiredRE     = regexp.MustCompile(`(?i)\b(?:not|never)\s+(?:yet\s+)?expired\b|\bunexpired\b`)
	simulatedRE      = regexp.MustCompile(`(?i)\bsimulat(?:ed|ion)\b|\bfault[-_ ]?inject\w*|\b(?:chaos|drill)\b`)
)
