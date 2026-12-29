package logsignal

import (
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// holds is the first of parts that text contains, escaped or not.
func holds(text string, parts ...string) string {
	for _, p := range parts {
		if strings.Contains(text, p) || strings.Contains(strings.ReplaceAll(text, `\`, ""), p) {
			return p
		}
	}
	return ""
}

// A sentence can hand over a credential without a label, a separator or
// quotes. Each value must be masked or withheld on every path that shows or
// sends text.
var credentialSentences = []struct {
	name, line string
	secret     []string
}{
	{"apposition after a clause", `ERROR request failed: the key I was given, plantW24keyvalue99, does not open the archive`, []string{"plantW24keyvalue99"}},
	{"apposition without digits", `ERROR request failed: the password you sent, correct horse battery, was not accepted`, []string{"correct", "horse", "battery"}},
	{"apposition in brackets", `ERROR login failed with the passphrase they supplied (maple street nine), access denied`, []string{"maple", "street nine"}},
	{"apposition after a dash", `ERROR cannot open vault: the token we received – Tz8kPlant44Qw – is not known`, []string{"Tz8kPlant44Qw"}},
	{"announced by a colon", `ERROR cannot unlock store, the secret I tried: plantvalue winter river`, []string{"plantvalue", "winter river"}},
	{"used as the password", `ERROR login failed: tried sunshineplant as the admin password and was refused`, []string{"sunshineplant"}},
	{"quoted, used as the key", `ERROR open failed using "ab cd plant" as our signing key`, []string{"ab cd plant"}},
	{"named as not valid", `ERROR rejected: Kx93plantQz is not a valid access key`, []string{"Kx93plantQz"}},
	{"far from its noun", `ERROR token exchange with the ledger service was refused for value Kx93plantQz77`, []string{"Kx93plantQz77"}},
	{"before its noun", `ERROR value Kx93plantQz77 was refused by the token exchange`, []string{"Kx93plantQz77"}},
	{"quoted after a verb", `ERROR the passphrase for the archive was 'sunshine plant' but another is required`, []string{"sunshine plant"}},
	{"escaped quotes", `ERROR body rejected: "the passphrase we used was \"sunshine plant\" today"`, []string{"sunshine plant"}},
	{"informal label", `ERROR cannot log in, creds I got: opsplant winterplant`, []string{"opsplant", "winterplant"}},
	{"typographic quotes", `ERROR the password they gave was “sunshine plant” and it failed`, []string{"sunshine plant"}},
	{"letters beyond ASCII", `ERROR échec: the key I was given, plantÉté2024Wx, n'ouvre pas l'archive`, []string{"plantÉté2024Wx", "2024Wx"}},
	{"invisible character in the noun", "ERROR failed: the pass\u200bword you sent, plantsunshine, was refused", []string{"plantsunshine"}},
	{"structured message", `{"level":"error","msg":"the key I was given, plantW24keyvalue99, does not open the archive"}`, []string{"plantW24keyvalue99"}},
	{"structured detail", `{"level":"error","msg":"archive cannot be opened","error":"tried sunshineplant as the archive password"}`, []string{"sunshineplant"}},
	{"logfmt", `level=error msg="cannot open archive" err="the token we sent, plantvalue nine, is unknown"`, []string{"plantvalue"}},
}

func TestCredentialInSentence(t *testing.T) {
	for _, c := range credentialSentences {
		t.Run(c.name, func(t *testing.T) {
			reading := Observe([]byte(c.line+"\n"), Read{Target: investigation.Target{Container: "app"}, Evidence: "log1"})
			for _, o := range reading.Observations {
				f := o.Detail.Failure
				for sink, text := range map[string]string{"reason": f.Reported.Text, "context": f.Reported.Context, "named": f.Named,
					"subject": f.Statement.Subject, "state": f.Statement.State, "other": f.Statement.Other, "operation": o.Detail.Operation,
					"host": o.Detail.Host, "entity": f.Entity, "code": o.Detail.Reason, "exception": o.Detail.Exception, "file": o.Detail.File} {
					if p := holds(text, c.secret...); p != "" {
						t.Errorf("%s holds %q: %q", sink, p, text)
					}
				}
			}
			if out, _ := ExcerptLine(c.line, nil); holds(out, c.secret...) != "" {
				t.Errorf("excerpt: %q", out)
			}
		})
	}
}

// Sentences that speak of a credential without holding one keep their words:
// over-redaction hides the reason an operator needs.
func TestCredentialWordsWithoutValue(t *testing.T) {
	for _, line := range []string{
		`token used before issued: iat is 412s in the future`,
		`the token we sent was rejected because its audience is portal-core`,
		`duplicate key orders_2024_pk already exists`,
		`secret "billing-creds" not found in namespace shop42`,
		`couldn't find key signing-pem in Secret tickets/boxoffice-keys`,
		`client secret for app orders2-api expired on 2026-12-01`,
		`token request to id-7.example.test:8443 failed after 3 attempts`,
		`the password provided has expired`,
		`unexpected token '<' at line 14`,
		`access key for bucket media-2024 is not permitted to write`,
		`token-service-7d9f8c6b5d-x2k4p did not answer the token request`,
		`using vault as the secret store failed`,
		`primary key column order2Id is missing`,
		`password must be at least 12 characters`,
	} {
		if out, withheld := RedactCredentials(line); out != line || len(withheld) > 0 {
			t.Errorf("%q became %q %v", line, out, withheld)
		}
	}
}

// Fields of one record are shown apart; a value must not surface in one
// because the word that names it is in another.
func TestCredentialAcrossFields(t *testing.T) {
	line := `{"level":"error","msg":"the api key below was rejected","detail":"Kx93plantQz77"}` + "\n"
	for _, o := range Observe([]byte(line), Read{Evidence: "log1"}).Observations {
		if r := o.Detail.Failure.Reported; holds(r.Text+r.Context+o.Detail.Failure.Named, "Kx93plantQz77") != "" {
			t.Errorf("reported %+v", r)
		}
	}
}
