package main

import (
	"strings"
	"testing"
)

func TestRedactDiagnosticText(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		withheld       []string
		absent         []string
	}{
		{"password assignment", "Login to db.example.test:5432 failed, password=FAKE-PW-001 rejected", "Login to db.example.test:5432 failed, password=[WITHHELD]", []string{withheldBoundary}, []string{"FAKE-PW-001"}},
		{"quoted value with spaces", `config {"client_secret": "FAKE SECRET 002", "region": "r1"}`, `config {"client_secret": "[REDACTED]", "region": "r1"}`, nil, []string{"FAKE SECRET 002"}},
		{"authorization header", "Request failed with Authorization: Bearer FAKE.JWT.0003 for /v1/items", "Request failed with Authorization: Bearer [WITHHELD]", []string{withheldBoundary}, []string{"FAKE.JWT.0003"}},
		{"bare bearer token", "retrying with bearer FAKE-TOKEN-0004-abcdef after 401", "retrying with bearer [REDACTED] after 401", nil, []string{"FAKE-TOKEN-0004"}},
		{"api key header form", "sent x-api-key: FAKE-KEY-0005 to https://api.example.test/v2/ping", "sent x-api-key: [WITHHELD]", []string{withheldBoundary}, []string{"FAKE-KEY-0005"}},
		{"signed url parameters", "GET https://files.example.test/b/o.txt?X-Amz-Signature=FAKESIG006&X-Amz-Credential=FAKECRED007&versionId=3 returned 403", "GET https://files.example.test/b/o.txt?X-Amz-Signature=[REDACTED]&X-Amz-Credential=[REDACTED]&versionId=3 returned 403", nil, []string{"FAKESIG006", "FAKECRED007"}},
		{"connection string userinfo", "cannot connect to postgres://appuser:FAKE-PASS-008@db.example.test:5432/appdb", "cannot connect to postgres://[REDACTED]@db.example.test:5432/appdb", nil, []string{"FAKE-PASS-008"}},
		{"connection string key value", "Server=db.example.test;User Id=app;Password=FAKE-PW-009;Database=appdb timed out", "Server=db.example.test;User Id=app;Password=[WITHHELD]", []string{withheldBoundary}, []string{"FAKE-PW-009"}},
		{"token shapes without a name", "upstream replied with sk-test-FAKE0123456789 and ghp_FAKE0123456789012345678", "upstream replied with [REDACTED] and [REDACTED]", nil, []string{"FAKE0123456789"}},
		{"private key inside a sentence", "Failed to parse key -----BEGIN PRIVATE KEY----- MIIFAKE -----END PRIVATE KEY----- in signer", "Failed to parse key [private key withheld] in signer", []string{withheldPrivateKey}, []string{"MIIFAKE"}},
		{"unclosed quote withholds the rest", `auth failed: password="FAKE unterminated and more text`, `auth failed: password=[WITHHELD]`, []string{withheldBoundary}, []string{"FAKE unterminated"}},
		{"opening bracket withholds the rest", "client_secret={FAKE: 1, other", "client_secret=[WITHHELD]", []string{withheldBoundary}, []string{"FAKE: 1"}},
		{"text without credentials is unchanged", "Destination 'queue-7f3a' does not exist at host-1.example.test:9092", "Destination 'queue-7f3a' does not exist at host-1.example.test:9092", nil, nil},
		{"identifier containing token word but no assignment", "token acquisition failed for tenant 1b4e6c2a-0000-4000-8000-000000000001", "token acquisition failed for tenant 1b4e6c2a-0000-4000-8000-000000000001", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, withheld := redactDiagnosticText(tc.in)
			if got != tc.want {
				t.Errorf("redacted = %q\nwant      %q", got, tc.want)
			}
			if strings.Join(withheld, ",") != strings.Join(tc.withheld, ",") {
				t.Errorf("withheld = %q, want %q", withheld, tc.withheld)
			}
			for _, secret := range tc.absent {
				if strings.Contains(got, secret) {
					t.Errorf("%q survived", secret)
				}
			}
		})
	}
}
