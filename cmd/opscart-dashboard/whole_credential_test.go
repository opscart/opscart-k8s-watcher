package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// labelledCredentials are layouts in which a log labels a credential, @@.
var labelledCredentials = []struct{ name, log string }{
	{"next line", "Password:\n@@"},
	{"next line of a record", "ERROR login failed\n2026-12-21 10:00:00 INFO [main] c.a.Boot : password:\n2026-12-21 10:00:00 INFO [main] c.a.Boot : @@"},
	{"line after a blank one", "Enter password:\n\n@@"},
	{"line after a variable", "DB_PASSWORD\n@@"},
	{"YAML block", "password: >-\n  @@"},
	{"next line of JSON", "{\n  \"password\":\n    \"@@\"\n}"},
	{"name and value", "ERROR bad environment name: DB_PASSWORD value: @@"},
	{"manifest", "env:\n- name: APP\n  value: prod\n- name: DB_PASSWORD\n  value: @@\n- name: MODE\n  value: fast"},
	{"manifest, value first", "- value: @@\n  name: DB_PASSWORD"},
	{"JSON pairs", `{"level":"error","msg":"bad environment","env":[{"name":"APP","value":"prod"},{"name":"dbPassword","value":"@@"}]}`},
	{"JSON inside JSON", `{"level":"error","msg":"refused","error":"{\"key\":\"client_secret\",\"value\":\"@@\"}"}`},
	{"credentials object", `{"level":"error","msg":"login failed","credentials":{"user":"svc","value":"@@"}}`},
	{"credentials list", `{"level":"error","msg":"login failed","credentials":["svc","@@"]}`},
	{"logfmt pair", `level=error name=DB_PASSWORD value="@@"`},
	{"XML", `<entry name="password" value="@@"/>`},
	{"Spanish", "ERROR contraseña: @@"},
	{"Spanish sentence", "ERROR la contraseña es @@"},
	{"Spanish, quoted", `ERROR la contraseña "@@" fue rechazada`},
	{"Portuguese", "ERROR senha: @@"},
	{"French", "ERROR mot de passe : « @@ »"},
	{"German", "ERROR Kennwort ist @@"},
	{"Turkish", "ERROR şifre: @@"},
	{"Russian", "ERROR пароль: @@"},
	{"Chinese", "ERROR 密码：@@"},
	{"Japanese", "ERROR パスワードは@@です"},
	{"Spanish pair", "ERROR name: contraseña value: @@"},
	{"English, several words", "ERROR passphrase: @@"},
}

// joinedWords is a value of several words however its words are joined.
func joinedWords(value string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)` + strings.Join(strings.Fields(value), `(?:%20|[\s_+-])+`))
}

// A password made of the words that failures are told with is masked as a
// whole wherever the log repeats it, in the preview and in the request.
func TestWholeCredentialsOnTheWire(t *testing.T) {
	const repeated = "\nERROR cannot use @@ again\n" +
		`{"level":"error","msg":"login refused","error":{"message":"tried @@"}}` +
		"\njava.lang.IllegalStateException: @@\n\tat com.acme.Login.open(Login.java:4)"
	for _, mode := range []aianalysis.DisclosureMode{aianalysis.DisclosureStrict, aianalysis.DisclosureBalanced} {
		for _, f := range labelledCredentials {
			for _, value := range []string{"open file table", "connection refused", "deadlock"} {
				h, sent := wireHarness(t, mode, strings.ReplaceAll(f.log+repeated, "@@", value))
				p := h.preview(t)
				h.investigate(p.SnapshotID)
				if len(*sent) != 1 || (*sent)[0] != p.Disclosure.Body {
					t.Fatalf("%s: %d requests, or one that differs from its preview", f.name, len(*sent))
				}
				shown, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				if at := joinedWords(value).FindString((*sent)[0] + string(shown)); at != "" {
					t.Errorf("%s, %s: %q was sent in %q", mode, f.name, at, previewDetails(p.Items))
				}
				if !strings.Contains((*sent)[0], "IllegalStateException") {
					t.Errorf("%s, %s: the failure itself is missing", mode, f.name)
				}
			}
		}
	}
}

// Words joined in another way are the same credential.
func TestWholeCredentialsJoinedOtherwise(t *testing.T) {
	for _, again := range []string{"open  file  table", "OPEN File Table", "open_file_table", "open-file-table", "open+file+table", "open%20file%20table", `"open file table"`, "/data/open file table/x"} {
		for mode, sent := range bothModes("Password:\nopen file table\nERROR cannot use " + again) {
			if joinedWords("open file table").MatchString(sent) {
				t.Errorf("%s: %q was sent in %q", mode, again, sent)
			}
		}
	}
}

// A value of known and unknown words leaves none of them.
func TestCredentialsOfMixedWords(t *testing.T) {
	for _, f := range append(labelledCredentials, struct{ name, log string }{"English, quoted", `ERROR password="@@"`}) {
		for mode, sent := range bothModes(strings.ReplaceAll(f.log+"\nERROR cannot use @@", "@@", "padlock mutex vector")) {
			if strings.Contains(sent, "mutex") || !strings.Contains(sent, "ERROR cannot use") {
				t.Errorf("%s, %s: sent %q", mode, f.name, sent)
			}
		}
	}
}

// What no label gives as a credential stays, also in a log that has a label.
func TestDiagnosticPhrasesWithoutCredential(t *testing.T) {
	const failure = "ERROR connection refused"
	for _, before := range []string{
		"INFO starting",
		"ERROR invalid password",
		"ERROR cannot read token:",
		"password:",
		"credentials:\n  user: svc",
		"ERROR name: TOKEN_TTL value: connection refused",
		"ERROR name: app value: connection refused",
		"ERROR cache key: connection refused",
		"ERROR invalid value: connection refused\nname: DB_PASSWORD",
		"ERROR password=marmot was rejected",
		"Password:\nopen file table",
		"ERROR la clave es incorrecta",
	} {
		for mode, sent := range bothModes(before + "\n" + failure) {
			if !strings.Contains(sent, failure) {
				t.Errorf("%s, after %q: %q lacks the failure", mode, before, sent)
			}
		}
	}
}
