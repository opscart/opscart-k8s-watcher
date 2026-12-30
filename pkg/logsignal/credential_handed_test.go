package logsignal

import (
	"slices"
	"testing"
)

func TestHandedCredentials(t *testing.T) {
	for log, want := range map[string]string{
		"Password:\nopen file table":                                                    "open file table",
		"INFO password: >-\n\n  open file table":                                        "open file table",
		"2026-12-21T10:00:00.1Z DB_PASSWORD\n2026-12-21T10:00:00.1Z open file":          "open file",
		"{\n  \"password\":\n    \"open file\"\n}":                                      "open file",
		"- name: APP\n  value: prod\n- name: DB_PASSWORD\n  value: open file":           "open file",
		"- value: open file\n  name: DB_PASSWORD":                                       "open file",
		`{"env":[{"name":"APP","value":"prod"},{"name":"apiKey","value":"a \"b\" c"}]}`: `a "b" c`,
		`{"credentials":{"user":"svc","value":"open file"}}`:                            "open file",
		`{"credentials":["svc","open file"]}`:                                           "open file",
		"contraseña: open file para svc":                                                "open file",
		"mot de passe : « open file »":                                                  "open file",
		"パスワードはopen fileです":                                                             "open file",
		"password: open file table":                                                     "open file table",
	} {
		if got := HandedCredentials(log); !slices.ContainsFunc(got, func(c Credential) bool { return c.Value == want && !c.Weak }) {
			t.Errorf("%q: %v lacks %q", log, got, want)
		}
	}
	// Without a label there is no credential, nor where the label belongs to
	// what failed, to something about a credential or to another pair.
	for _, log := range []string{
		"ERROR connection refused",
		"ERROR invalid password\nconnection refused",
		"ERROR cannot read token:\nconnection refused",
		"password:\nERROR connection refused",
		"credentials:\n  user: svc",
		"name: TOKEN_TTL value: connection refused",
		"name: app value: connection refused",
		"cache key: connection refused",
		"ERROR invalid value: connection refused\nname: DB_PASSWORD",
		"- name: DB_PASSWORD\n  value: \"\"\n- name: MODE\n  value: connection refused",
	} {
		if got := HandedCredentials(log); len(got) != 0 {
			t.Errorf("%q gives no credential, got %v", log, got)
		}
	}
}
