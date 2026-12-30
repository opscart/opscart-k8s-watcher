package logsignal

import (
	"slices"
	"strings"
	"testing"
)

func TestExcerptLineFields(t *testing.T) {
	for _, tc := range []struct{ name, line, want string }{
		{"fields after a console line", "2026-12-21T06:20:00.000Z\tERROR\tclient.go:88\trequest failed\t{\"error\": \"connection refused\"}", `error="connection refused"`},
		{"a number for a time", `{"level":"error","ts":1766282400.1,"msg":"request failed"}`, "time=2025-12-21T02:00:00Z"},
		{"a message of several lines", `{"level":"error","msg":"request failed","error":"2 errors occurred:\n\tconnection refused\n\tpermission denied"}`, "| connection refused | permission denied"},
	} {
		if got, _ := ExcerptLine(tc.line, &ExcerptRules{}); !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q lacks %q", tc.name, got, tc.want)
		}
	}
	// The fields are read for credentials like any other.
	got, _ := ExcerptLine("ERROR\trequest failed\t{\"password\": \"marmot\", \"error\": \"denied\"}", &ExcerptRules{})
	if strings.Contains(got, "marmot") {
		t.Errorf("a credential in trailing fields was kept: %q", got)
	}
}

// The caller's words are asked about ordinary text only.
func TestExcerptRulesWord(t *testing.T) {
	every := &ExcerptRules{Word: func(string) bool { return true }}
	if got, _ := ExcerptLine("ERROR marmot failed", every); !strings.Contains(got, "marmot") {
		t.Errorf("a word the caller knows was masked: %q", got)
	}
	for _, line := range []string{"ERROR login failed: password=marmot", "ERROR the password is marmot", "ERROR login failed for x7Kq9Zt2Lm4Vb8"} {
		got, _ := ExcerptLine(line, every)
		if strings.Contains(got, "marmot") || strings.Contains(got, "x7Kq9Zt2Lm4Vb8") {
			t.Errorf("%q was sent as %q", line, got)
		}
	}
}

func TestWordsAfterCredentials(t *testing.T) {
	for line, want := range map[string][]string{
		"login with password marmot was refused": {"marmot"},
		"password: audience":                     {"audience"},
		"token audience does not match":          nil,
		"token acquisition failed":               nil,
		"connection refused":                     nil,
	} {
		if got := WordsAfterCredentials(line); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
	}
	for _, label := range []string{"password", "DB_PASSWD", "pwd", "passphrase", "client_secret", "api key", "credentials", "auth", "private key", "creds", "otp", "access code", "recovery value", "recovery code", "one-time code", "contrasena", "clave", "senha",
		"segredo", "jeton", "Kennwort", "Schlussel", "Geheimnis", "parola", "chiave", "segreto", "wachtwoord", "sleutel", "haslo", "klucz", "losenord", "adgangskode", "salasana", "sifre", "пароль", "密码", "パスワード"} {
		for _, form := range []string{label + ": opal marmot", "refused\n" + label + ":\nopal marmot"} {
			if got := WordsAfterCredentials(form); !slices.Contains(got, "marmot") {
				t.Errorf("%q: %q lacks the value's last word", form, got)
			}
		}
	}
}
