package main

import (
	"strings"
	"testing"
)

func TestSanitizedLogExcerpt(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"structured outbound", "2026-11-29T20:07:51.437864260Z ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404", "operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"},
		{"same error different direction", `{"direction":"inbound","method":"GET","route":"/v1/users/alice?token=abc","status":503,"body":"alice@example.org"}`, "direction=inbound method=GET route=/v1/users/[redacted] status=503"},
		{"nested exception", "INFO starting\nException in thread \"user-private\" com.example.CatalogFetchException: private data\n   at org.example.App.run(App.java:100)\n2026-11-29T20:07:51Z Caused by: java.sql.SQLTimeoutException: private query", "CatalogFetchException\nCaused by: SQLTimeoutException"},
		{"json error", `{"message":"org.example.CustomException: hello Jane\nCaused by: java.net.SocketException: Jane Doe"}`, "CustomException\nCaused by: SocketException"},
		{"identity", "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired", "operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: client secret expired"},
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
