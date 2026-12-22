package logsignal

import (
	"bufio"
	"bytes"
	"encoding/json"
	"maps"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The category classifier moved here from the dashboard unchanged, except
// that its credential expiry check now reads the detail value with
// SecretExpiry's expression. legacyCategories is the dashboard
// implementation as it stood before the move (ai_log_signals.go and
// ai_log_signal_lifecycle.go at 74cd3fc), kept to prove the counts are
// identical. One count differs on purpose: a simulated expiry used to be
// counted, and so sent, as a reported one.
var (
	legacyTokenOperation      = regexp.MustCompile(`(?:^|\s)operation=acquire_token(?:\s|$)`)
	legacyTokenUnauthorized   = regexp.MustCompile(`(?:^|\s)status=401(?:\s|$)`)
	legacyExpiredClientSecret = regexp.MustCompile(`(?:^|\s)detail=invalid_client:\s+client secret (?:has )?expired(?:[.!]?)(?:\s*$)`)
	legacyGenericErrorMarker  = regexp.MustCompile(`(?:^|[\s:([{])(?:error|exception|failure|failed)(?:$|[\s:,;!?)}\]])`)
)

func legacyCategories(data []byte, limit int) (map[Category]int, int) {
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
		if bytes.Contains(line, []byte("operation=acquire_token")) && legacyTokenOperation.Match(line) && legacyTokenUnauthorized.Match(line) {
			increment(TokenHTTP401)
			if legacyExpiredClientSecret.Match(line) {
				increment(CredentialExpired)
			}
			matched = true
		}
		for _, category := range lifecycle(line) {
			increment(category)
			matched = true
		}
		switch legacySeverity(line) {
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
		if !matched && legacyGenericErrorMarker.Match(line) {
			increment(UnknownErrorMarker)
		}
	}
	return counts, linesInspected
}

func legacySeverity(line []byte) severity {
	if bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) {
		var record struct {
			Level    string `json:"level"`
			Severity string `json:"severity"`
			LogLevel string `json:"log_level"`
		}
		if json.Unmarshal(line, &record) != nil {
			return severityUnknown
		}
		for _, level := range []string{record.Level, record.Severity, record.LogLevel} {
			if level != "" {
				return knownSeverity([]byte(level))
			}
		}
		return severityUnknown
	}
	for _, marker := range [][]byte{[]byte(" message="), []byte(" msg=")} {
		if index := bytes.Index(line, marker); index >= 0 {
			line = line[:index]
		}
	}
	match := severityField.FindSubmatch(line)
	if len(match) == 0 {
		match = severityPrefix.FindSubmatch(line)
	}
	if len(match) < 2 {
		return severityUnknown
	}
	return knownSeverity(match[1])
}

// categoryCorpus covers every category, the token and expiry edge forms and
// lines that must match nothing.
var categoryCorpus = []string{
	"ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: client secret expired",
	"ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired",
	"operation=acquire_token status=401 detail=invalid_client:\tclient secret has expired.  ",
	"operation=acquire_token status=401 detail=invalid_client:  simulated   client secret expired!",
	"operation=acquire_token status=401 detail=invalid_client: client secret expired detail=x",
	"operation=acquire_token status=401 detail=x detail=invalid_client: client secret expired",
	"operation=acquire_token status=401 xdetail=invalid_client: client secret expired",
	"operation=acquire_token status=401 detail=invalid_client: client  secret expired",
	"operation=acquire_token status=4010", "operation=acquire_tokens status=401",
	"Operation=ACQUIRE_TOKEN Status=401 Detail=Invalid_Client: Client Secret Expired",
	`{"level":"error","msg":"failed to acquire token","status":401}`,
	`{"severity":"WARNING","message":"slow"}`, `{"log_level":"info"}`, `{"level":`,
	"level=warn msg=\"level=error inside\"", "2026-01-01 10:00:00 [main] ERROR boom",
	"[WARN] disk usage high", "12:00:01.123 FATAL halting", "INFO Started DemoApplication in 3.2 seconds",
	"Application started successfully", "Tomcat started on port 8080", "ready to accept connections",
	"Commencing graceful shutdown", "shutting down gracefully", "panic: runtime error",
	"fatal error: all goroutines are asleep", "Uncaught exception in thread main",
	"context deadline exceeded (Client.Timeout exceeded)", "dial tcp: lookup db: no such host",
	"connect: connection refused", "read: connection reset by peer", "x509: certificate signed by unknown authority",
	"authentication failed for user", "HTTP 401 Unauthorized", "permission denied", "403 Forbidden",
	"invalid configuration: missing key", "java.lang.OutOfMemoryError: out of memory", "no space left on device",
	"received SIGTERM", "signal: killed", "ExampleErrorSink started", "error-channel ready",
	"request failed: upstream", "Traceback (most recent call last):",
	"TypeError: can only concatenate str (not \"NoneType\") to str", "", "   ", "\t\r",
}

func TestCategoryParity(t *testing.T) {
	data := []byte(strings.Join(categoryCorpus, "\n"))
	for _, limit := range []int{1, 2, 200} {
		got, gotLines := Categories(data, limit)
		want, wantLines := legacyCategories(data, limit)
		if gotLines != wantLines || !maps.Equal(got, want) {
			t.Fatalf("limit %d: got %d %v, want %d %v", limit, gotLines, got, wantLines, want)
		}
	}
	for _, line := range categoryCorpus {
		got, _ := Categories([]byte(line), 200)
		want, _ := legacyCategories([]byte(line), 200)
		if !maps.Equal(got, want) {
			t.Errorf("line %d bytes: got %v, want %v", len(line), got, want)
		}
	}
}

// Recombined corpus fragments probe the expiry detail and token forms with
// spacing, case and ordering the hand-written corpus does not.
func TestCategoryParityRecombined(t *testing.T) {
	fragments := []string{"operation=acquire_token", "status=401", "detail=", "invalid_client:", " ", "  ",
		"\t", "simulated", "client secret", "has", "expired", ".", "!", "error", "ERROR", "{", "}", `"level":"error"`,
		"msg=", "timeout", "x509:", "failed", "panic", "token", "401 unauthorized", "\r"}
	r := rand.New(rand.NewSource(7))
	var lines []string
	for range 5000 {
		var b strings.Builder
		for range 1 + r.Intn(10) {
			b.WriteString(fragments[r.Intn(len(fragments))])
			if r.Intn(2) == 0 {
				b.WriteByte(' ')
			}
		}
		lines = append(lines, b.String())
	}
	for _, line := range lines {
		got, _ := Categories([]byte(line), 200)
		want, _ := legacyCategories([]byte(line), 200)
		if !maps.Equal(got, want) {
			t.Fatalf("recombined line of %d bytes: got %v, want %v", len(line), got, want)
		}
	}
}

func TestCategoriesReturnOnlyFixedCategories(t *testing.T) {
	counts, _ := Categories([]byte(strings.Join(categoryCorpus, "\n")), 200)
	if len(counts) < 20 {
		t.Fatalf("corpus covers %d categories", len(counts))
	}
	for c := range counts {
		if !slices.Contains(CategoryOrder, c) {
			t.Errorf("category %q outside the frozen vocabulary", c)
		}
	}
}
