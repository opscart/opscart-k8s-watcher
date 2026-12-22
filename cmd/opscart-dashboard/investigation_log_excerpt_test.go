package main

import (
	"encoding/json"
	"math/rand"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSanitizedLogExcerpt(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"structured outbound", "2026-11-29T20:07:51.437864260Z ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404", "operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"},
		{"same error different direction", `{"direction":"inbound","method":"GET","route":"/v1/users/alice?token=abc","status":503,"body":"alice@example.org"}`, "direction=inbound method=GET route=/v1/users/[redacted] status=503"},
		{"nested exception", "INFO starting\nException in thread \"user-private\" com.example.CatalogFetchException: private data\n   at org.example.App.run(App.java:100)\n2026-11-29T20:07:51Z Caused by: java.sql.SQLTimeoutException: private query", "CatalogFetchException\nCaused by: SQLTimeoutException"},
		{"json error", `{"message":"org.example.CustomException: hello Jane\nCaused by: java.net.SocketException: Jane Doe"}`, "CustomException\nCaused by: SocketException"},
		{"identity", "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired", "operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired"},
		{"identity unknown", "ERROR operation=acquire_token status=401 detail=invalid_client: xyz", "operation=acquire_token status=401"},
		{"deduplicates", "ERROR operation=load_part status=410\nERROR operation=load_part status=410", "operation=load_part status=410"},
		{"secret fields excluded", "ERROR secret=abc user=user@example.org request_body=abc operation=check status=499", "operation=check status=499"},
		{"private key multiline", "-----BEGIN PRIVATE KEY-----\nERROR status=403\n-----END PRIVATE KEY-----", ""},
		{"injection in msg", `ERROR msg="failed operation=steal status=401"`, ""},
		{"unclassified free text", "ERROR call failed for Jane Doe, token sk-xyz", ""},
		{"label with token", "ERROR operation=sk-live_sensitive status=418", "status=418"},
		{"route with credential", "ERROR method=GET route=https://user:pass@private.internal/v1/api status=503", "method=GET status=503"},
		{"private route identifier", "ERROR route=/v1/123456789/storage?token=abc status=404", "status=404"},
		{"successful response", "INFO operation=load_catalog direction=outbound status=200", ""},
		{"oversize", strings.Repeat("X", int(investigationLogMaxBytes)) + "ERROR status=401", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sanitizedLogExcerpt([]byte(tt.input)); got != tt.want {
				t.Errorf("sanitized excerpt = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSanitizedLogExcerptBounded(t *testing.T) {
	input := strings.Repeat("ERROR status=401\nERROR status=503\n", 40) + "Caused by: io.example.NewFailure: private@example.org"
	got := sanitizedLogExcerpt([]byte(input))
	if len(got) > maxLogExcerptBytes || !strings.HasSuffix(got, "Caused by: NewFailure") || strings.Contains(got, "private") {
		t.Fatal(got)
	}
}

// The request-record half of sanitizedLogEntry now uses pkg/logsignal.
// legacySanitizedLogEntry is the implementation as it stood before (at
// 74cd3fc), kept to prove the excerpt is unchanged. The one intended
// difference: the expiry detail is read with logsignal.SecretExpiry, which
// also accepts runs of whitespace after "invalid_client:" and trailing
// whitespace. The output for such a record is the same fixed detail.
var (
	legacyExcerptLabel  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)
	legacyAPIVersion    = regexp.MustCompile(`^v[0-9]{1,3}$`)
	legacyIdentityError = regexp.MustCompile(`^invalid_client: (?:simulated )?client secret (has )?expired[.!]?$`)
)

func legacySanitizedLogEntry(line string) excerptEntry {
	stamp, rest, hasRest := strings.Cut(line, " ")
	if hasRest {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			line = strings.TrimSpace(rest)
		}
	}
	var fields map[string]string
	if strings.HasPrefix(line, "{") {
		var record map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &record) != nil {
			return excerptEntry{}
		}
		fields = make(map[string]string)
		for _, key := range []string{"operation", "direction", "dependency", "method", "route", "status", "detail"} {
			var value string
			if raw := record[key]; raw != nil {
				if json.Unmarshal(raw, &value) == nil {
					fields[key] = value
				} else if key == "status" {
					fields[key] = string(raw)
				}
			}
		}
		if raw := record["message"]; raw != nil && len(fields) == 0 {
			var message string
			if json.Unmarshal(raw, &message) == nil {
				var causes []string
				for _, part := range strings.Split(message, "\n") {
					if cause, ok := sanitizedJavaCause(strings.TrimSpace(part)); ok {
						causes = append(causes, cause.String())
					}
				}
				return excerptEntry{text: strings.Join(causes, "\n")}
			}
		}
	} else {
		for _, level := range []string{"ERROR ", "FATAL ", "WARN "} {
			if strings.HasPrefix(line, level) {
				line = strings.TrimPrefix(line, level)
				break
			}
		}
		if cause, ok := sanitizedJavaCause(line); ok {
			return cause
		}
		fields = make(map[string]string)
		// Consume only a leading sequence of key=value fields. Never extract
		// apparent fields from a quoted message or arbitrary trailing prose.
		for line != "" {
			key, remaining, ok := strings.Cut(line, "=")
			if !ok || !legacyExcerptLabel.MatchString(key) {
				break
			}
			if key == "detail" {
				fields[key] = remaining
				break
			}
			if strings.HasPrefix(remaining, "\"") || strings.HasPrefix(remaining, "'") {
				break
			}
			var value string
			value, line, _ = strings.Cut(remaining, " ")
			line = strings.TrimLeft(line, " ")
			if _, duplicate := fields[key]; duplicate {
				return excerptEntry{}
			}
			fields[key] = value
		}
	}

	status, err := strconv.Atoi(fields["status"])
	if err != nil || len(fields["status"]) != 3 || status < 400 || status > 599 {
		return excerptEntry{}
	}
	var result []string
	if v := fields["operation"]; legacySafeLogLabel(v) {
		result = append(result, "operation="+v)
	}
	if v := fields["direction"]; v == "outbound" || v == "inbound" {
		result = append(result, "direction="+v)
	}
	if v := fields["dependency"]; legacySafeLogLabel(v) {
		result = append(result, "dependency="+v)
	}
	switch method := fields["method"]; method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		result = append(result, "method="+method)
	}
	if route := legacySanitizedRoute(fields["route"]); route != "" {
		result = append(result, "route="+route)
	}
	result = append(result, "status="+fields["status"])
	if legacyIdentityError.MatchString(fields["detail"]) {
		// The former sanitizer wrote a simulated expiry as a real one.
		simulated := ""
		if strings.Contains(fields["detail"], "simulated") {
			simulated = "simulated "
		}
		result = append(result, "detail=invalid_client: "+simulated+"client secret expired")
	}
	return excerptEntry{text: strings.Join(result, " ")}
}

func legacySafeLogLabel(s string) bool {
	if !legacyExcerptLabel.MatchString(s) {
		return false
	}
	// Standard credential formats can also conform to the service-label grammar.
	for _, prefix := range []string{"sk-", "sk_", "ghp_", "gho_", "github_pat_", "xox", "eyj", "akia", "asia"} {
		if strings.HasPrefix(s, prefix) {
			return false
		}
	}
	return true
}

func legacySanitizedRoute(raw string) string {
	path, _, _ := strings.Cut(raw, "?")
	path, _, _ = strings.Cut(path, "#")
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	result := ""
	if legacyAPIVersion.MatchString(parts[0]) {
		result = "/" + parts[0]
		parts = parts[1:]
	}
	if len(parts) > 0 && parts[0] != "" {
		if !legacySafeLogLabel(parts[0]) {
			return ""
		}
		result += "/" + parts[0]
		if len(parts) > 1 {
			result += "/[redacted]"
		}
	}
	if result == "" {
		return "/"
	}
	return result
}

func TestSanitizedLogEntryParity(t *testing.T) {
	corpus := []string{
		"2026-11-29T20:07:51.437864260Z ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404",
		`{"direction":"inbound","method":"GET","route":"/v1/users/alice?token=abc","status":503}`,
		`{"operation":"acquire_token","status":"401","detail":"invalid_client: client secret has expired."}`,
		`{"status":401.0}`, `{"status":true}`, `{"status":"40"}`, `{"message":"x"}`, `{"message":7}`, `{"message":null}`,
		`{"MESSAGE":"com.example.FooException: x"}`, `{"status":401,"status":402}`, `{bad`,
		"ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired",
		"FATAL operation=a status=500", "WARN operation=a status=599", "WARNING operation=a status=500",
		"ERROR ERROR operation=a status=500", "operation=a operation=b status=500", "operation=\"x\" status=500",
		"status=+40", "status=4011", "status=399", "status=600", "status=401 route=//evil", "status=401 route=/v1",
		"status=401 route=/", "status=401 route=/V1/Items/1", "status=401 route=/v1/sk-live/1", "status=401 method=get",
		"status=401 direction=Outbound", "status=401 dependency=ghp_abc", "status=401 operation=Load",
		"com.example.FooException: status=500 operation=x", "Caused by: java.io.IOException: status=401",
		"ERROR {\"status\":401}", "  operation=a status=500  ", "",
	}
	r := rand.New(rand.NewSource(11))
	parts := []string{"operation=acquire_token", "direction=outbound", "direction=inbound", "dependency=dep-1",
		"method=GET", "method=post", "route=/v2/orders/9", "route=/x?y", "status=401", "status=404", "status=abc",
		"detail=invalid_client: client secret expired", "detail=other", "secret=abc", "ERROR", "msg=\"q\"", "k=v"}
	for range 3000 {
		var fields []string
		for range 1 + r.Intn(6) {
			fields = append(fields, parts[r.Intn(len(parts))])
		}
		line := strings.Join(fields, " ")
		if r.Intn(3) == 0 {
			line = time.Date(2026, 1, 1, 0, 0, r.Intn(60), 0, time.UTC).Format(time.RFC3339Nano) + " " + line
		}
		corpus = append(corpus, line)
		obj := map[string]any{}
		for _, f := range fields {
			if k, v, ok := strings.Cut(f, "="); ok {
				if n, err := strconv.Atoi(v); err == nil && r.Intn(2) == 0 {
					obj[k] = n
				} else {
					obj[k] = v
				}
			}
		}
		if b, err := json.Marshal(obj); err == nil {
			corpus = append(corpus, string(b))
		}
	}
	for i, line := range corpus {
		if got, want := sanitizedLogEntry(line), legacySanitizedLogEntry(line); got.String() != want.String() {
			t.Fatalf("corpus line %d: got %q, want %q", i, got.String(), want.String())
		}
	}
	// The intended difference: whitespace variants of the expiry detail.
	for _, line := range []string{
		"operation=acquire_token status=401 detail=invalid_client:  client secret expired",
		`{"operation":"acquire_token","status":401,"detail":"invalid_client: client secret expired \r"}`,
	} {
		got := sanitizedLogEntry(line).String()
		if want := legacySanitizedLogEntry(line).String() + " detail=invalid_client: client secret expired"; got != want {
			t.Errorf("whitespace variant: got %q, want %q", got, want)
		}
	}
}
