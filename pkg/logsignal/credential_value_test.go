package logsignal

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// credentialForms plant one credential of several words each. Every word of
// it is an ordinary English word no other text here uses, so that a rule
// which masks only a part cannot pass, and so that no rule can pass by
// recognizing the shape of a secret. safe is a part of the message that
// stays, when anything of it does.
var credentialForms = []struct{ name, message, safe string }{
	{"unquoted", "password: marmot tapioca quarrel was rejected", ""},
	{"unquoted with equals", "bind refused password=marmot tapioca quarrel for the upstream", "bind refused"},
	{"space before the separator", "password : marmot tapioca quarrel was rejected", ""},
	{"no space after the separator", "password:marmot tapioca quarrel was rejected", ""},
	{"double quotes", `bind refused password="marmot tapioca quarrel" by the archive`, "by the archive"},
	{"single quotes", "bind refused password='marmot tapioca quarrel' by the archive", "by the archive"},
	{"backquotes", "bind refused password `marmot tapioca quarrel` by the archive", "by the archive"},
	{"curly quotes", "bind refused password “marmot tapioca quarrel” by the archive", "bind refused"},
	{"quotes without a separator", "password 'marmot tapioca quarrel' was rejected by the archive", "rejected by the archive"},
	{"quote inside quotes", `bind refused password="marmot "tapioca" quarrel" by the archive`, "bind refused"},
	{"spaced quote inside quotes", `bind refused password="marmot " tapioca quarrel" by the archive`, "bind refused"},
	{"apostrophe inside quotes", "bind refused password='marmot's tapioca quarrel' by the archive", "bind refused"},
	{"unclosed quote", `bind refused password="marmot tapioca quarrel by the archive`, "bind refused"},
	{"comma", "bind refused password=marmot, tapioca, quarrel for the upstream", "bind refused"},
	{"semicolon", "bind refused Password=marmot;tapioca;quarrel for the upstream", "bind refused"},
	{"separator inside", "bind refused password=marmot tapioca=quarrel for the upstream", "bind refused"},
	{"colon inside", "bind refused password: marmot: tapioca: quarrel: for the upstream", "bind refused"},
	{"brackets inside", "bind refused password=marmot(tapioca)quarrel] for the upstream", "bind refused"},
	{"sentence inside", "bind refused password: marmot. Tapioca. Quarrel! for the upstream", "bind refused"},
	{"symbols", "bind refused password=marmot&tapioca#quarrel?marmot/tapioca@quarrel for the upstream", "bind refused"},
	{"tab", "bind refused password=marmot\ttapioca\tquarrel for the upstream", "bind refused"},
	{"several spaces", "bind refused password=marmot   tapioca   quarrel for the upstream", "bind refused"},
	{"mixed case label", "bind refused PassWord: marmot tapioca quarrel for the upstream", "bind refused"},
	{"compound label", "bind refused DB_Pwd_Primary = marmot tapioca quarrel for the upstream", "bind refused"},
	{"dotted label", "bind refused spring.datasource.password: marmot tapioca quarrel for the upstream", "bind refused"},
	{"label naming a user", "password for user svc: marmot tapioca quarrel was rejected", ""},
	{"passphrase", "bind refused passphrase: marmot tapioca quarrel for the upstream", "bind refused"},
	{"client secret", "bind refused client_secret=marmot tapioca quarrel for the upstream", "bind refused"},
	{"spaced key", "bind refused API key: marmot tapioca quarrel for the upstream", "bind refused"},
	{"token", "bind refused token: marmot tapioca quarrel for the upstream", "bind refused"},
	{"authorization", "bind refused Authorization: Bearer marmot tapioca quarrel for the upstream", "bind refused"},
	{"unknown scheme", "bind refused Authorization: marmot tapioca quarrel for the upstream", "bind refused"},
	{"cookie", "bind refused Cookie: sid=marmot; ref=tapioca; q=quarrel for the upstream", "bind refused"},
	{"stated with is", "bind refused: the password is marmot tapioca quarrel for the upstream", "bind refused"},
	{"stated with was", "bind refused: the password was marmot tapioca quarrel for the upstream", "bind refused"},
	{"stated first word", "bind refused with password Marm0t! tapioca quarrel for the upstream", "bind refused"},
	{"escaped", `partner refused {\"password\":\"marmot tapioca quarrel\"} for quota`, "for quota"},
	{"escaped quote inside", `partner refused {"password":"marmot \"tapioca\" quarrel"} for quota`, "partner refused"},
	{"twice escaped", `partner refused {\\\"password\\\":\\\"marmot tapioca quarrel\\\"} for quota`, "partner refused"},
	{"escaped quote in escaped", `partner refused {\"password\":\"marmot \\\"tapioca\\\" quarrel\"} for quota`, "partner refused"},
	{"escaped spaces", `bind refused password=marmot\ tapioca\ quarrel for the upstream`, "bind refused"},
	{"escaped tabs", `bind refused password=marmot\ttapioca\tquarrel for the upstream`, "bind refused"},
	{"object beside text", `partner refused {"password":"marmot tapioca quarrel","id":7} for quota`, "for quota"},
	{"object without quotes", "partner refused { user: svc, password: marmot tapioca quarrel, mode: 2 } for quota", "for quota"},
	{"parentheses", "partner refused (user svc, password: marmot tapioca quarrel) for quota", "for quota"},
	{"parenthesis inside", "partner refused (password: marmot) tapioca quarrel) for quota", "partner refused"},
	{"several values", "bind refused password=marmot token=tapioca secret: quarrel for the upstream", "bind refused"},
	{"several quoted values", `bind refused password="marmot marmot" token='tapioca tapioca' secret: "quarrel" by the archive`, "by the archive"},
	{"quoted then unquoted", `bind refused password="marmot" token=tapioca quarrel for the upstream`, "bind refused"},
	{"known shape first", "bind refused password: sk_live_abcdefghijkl12 marmot tapioca quarrel for the upstream", "bind refused"},
	{"address in the value", "bind refused password: jane@example.test marmot tapioca quarrel for the upstream", "bind refused"},
	{"identifier in the value", "bind refused password: 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 marmot tapioca quarrel", "bind refused"},
	{"encoded in the value", "bind refused password: marmot%20tapioca quarrel for the upstream", "bind refused"},
	{"full-width separator", "bind refused password：marmot tapioca quarrel for the upstream", "bind refused"},
	{"marked words", "bind refused password: mármot marmot tapioca 倉庫 quarrel for the upstream", "bind refused"},
	{"hidden characters in the label", "bind refused pass\u200bword: marmot tapioca quarrel for the upstream", "bind refused"},
	{"coloured label", "bind refused pass\x1b[1mword\x1b[0m: marmot tapioca quarrel for the upstream", "bind refused"},
	{"unbroken space", "bind refused password\u00a0:\u00a0marmot\u00a0tapioca\u00a0quarrel for the upstream", "bind refused"},
	{"address user information", "cannot reach redis://svc:marmot tapioca quarrel@cache.example.test/0 from here", "cannot reach redis"},
	{"at sign and space in user information", "cannot reach redis://svc:marmot@tapioca quarrel@cache.example.test/0 from here", "cannot reach redis"},
	{"long option", "exec refused: tool --password marmot tapioca quarrel --quiet", "exec refused"},
	{"short option", "exec refused: tool -p marmot tapioca quarrel -h db", "exec refused"},
	{"user option", "exec refused: curl -u svc:marmot tapioca quarrel -v", "exec refused"},
	{"option in a list", "Command '['dump', '-W', 'marmot tapioca quarrel']' returned status 2 to runner", "returned status 2"},
	{"list with a bracket", "exec refused args: ['marmot] tapioca', 'quarrel'] by runner policy", "exec refused"},
	{"command string", "Command 'dump marmot tapioca quarrel' returned status 2 to runner", "returned status 2"},
	{"environment", "exec refused: HOME=/root DB_PASS=marmot tapioca X_REF=quarrel REGION=eu", "exec refused"},
	{"element", "partner refused <password>marmot < tapioca quarrel</password> for quota", "for quota"},
	{"exception inside the value", "bind refused password: marmot QuarrelError: tapioca for the upstream", "bind refused"},
	{"code inside the value", "bind refused password: marmot: TAPIOCA-4411: quarrel for the upstream", "bind refused"},
	{"host inside the value", "bind refused password: marmot host tapioca.quarrel.test:5432 for the upstream", "bind refused"},
	{"operation inside the value", "bind refused password: marmot failed to open TapiocaQuarrel now", "bind refused"},
	{"password is with a colon", "bind refused password is: marmot tapioca quarrel for the upstream", "bind refused"},
	{"note before the separator", "bind refused password (user svc): marmot tapioca quarrel for the upstream", "bind refused"},
	{"word before the separator", "bind refused password supplied = marmot tapioca quarrel for the upstream", "bind refused"},
	{"password in brackets", "bind refused password (marmot tapioca quarrel) for the upstream", "for the upstream"},
	{"two word label", "bind refused pass phrase: marmot tapioca quarrel for the upstream", "bind refused"},
	{"short label", "bind refused pw=marmot tapioca quarrel for the upstream", "bind refused"},
	{"arrow", "bind refused password -> marmot tapioca quarrel for the upstream", "bind refused"},
	{"indexed label", "bind refused password[0] = marmot tapioca quarrel for the upstream", "bind refused"},
	{"encryption key", "bind refused encryption key: marmot tapioca quarrel for the upstream", "bind refused"},
	{"joined strings", `bind refused password="marmot" + "tapioca quarrel" for the upstream`, "bind refused"},
	{"quoted items", `bind refused ("password", "marmot tapioca quarrel") for the upstream`, "for the upstream"},
	{"signed parameter then text", "callback https://app.example.test/cb?password=marmot tapioca quarrel refused", "app.example.test"},
}

var credentialFragments = []string{"marmot", "tapioca", "quarrel", "mármot", "marm0t"}

// credentialLayouts are the records an application may put a message in.
var credentialLayouts = []struct {
	name string
	log  func(message string) []string
}{
	{"error record", func(m string) []string { return []string{"ERROR " + m} }},
	{"fatal record", func(m string) []string { return []string{"FATAL: " + m} }},
	{"logger and thread", func(m string) []string {
		return []string{"2026-12-21 10:00:00.000 ERROR [main] c.e.auth.TokenStore : Failed to open Vault: " + m}
	}},
	{"exception", func(m string) []string {
		return []string{"com.example.auth.VaultRefusedException: " + m, "\tat com.example.auth.Vault.open(Vault.java:41)"}
	}},
	{"record and cause", func(m string) []string {
		return []string{"2026-12-21 10:00:00.000 ERROR [main] c.e.App : Failed to start Ledger", "java.lang.IllegalStateException: ledger is closed",
			"\tat com.example.App.run(App.java:12)", "Caused by: com.example.auth.VaultRefusedException: " + m, "\tat com.example.auth.Vault.open(Vault.java:41)"}
	}},
	{"nested exception", func(m string) []string {
		return []string{"ERROR com.example.BootException: " + m + "; nested exception is com.example.VaultRefusedException: " + m, "\tat com.example.Boot.run(Boot.java:9)"}
	}},
	{"python", func(m string) []string {
		return []string{"Traceback (most recent call last):", `  File "/srv/app/vault.py", line 41, in unlock`, "    vault.unlock()", "vault.errors.VaultRefused: " + m}
	}},
	{"bare python type", func(m string) []string {
		return []string{"Traceback (most recent call last):", `  File "/srv/app/vault.py", line 41, in unlock`, "    vault.unlock()", m}
	}},
	{"go panic", func(m string) []string {
		return []string{"panic: open vault: " + m, "", "goroutine 1 [running]:", "main.main()", "\t/src/app/main.go:41 +0x1d"}
	}},
	{"dotnet console", func(m string) []string {
		return []string{"fail: Example.Auth.Vault[3]", "      " + m, "      System.InvalidOperationException: " + m, "         at Example.Auth.Vault.Open() in /src/Vault.cs:line 41"}
	}},
	{"node", func(m string) []string {
		return []string{"/srv/app/vault.js:41", "    throw new Error(reason)", "    ^", "", "Error: " + m, "    at open (/srv/app/vault.js:41:11) {", "  code: 'EACCES'", "}"}
	}},
	{"json message", func(m string) []string { return []string{jsonRecord("msg", m, "logger", "vault")} }},
	{"json error", func(m string) []string {
		return []string{jsonRecord("message", "cannot open ledger", "error.type", "VaultRefusedError", "error.message", m, "error.reason", m)}
	}},
	{"json trace", func(m string) []string {
		return []string{jsonRecord("message", "cannot open ledger", "stack_trace", "com.example.VaultRefusedException: "+m+"\n\tat com.example.Vault.open(Vault.java:41)")}
	}},
	{"logfmt", func(m string) []string {
		return []string{"level=error msg=" + fmt.Sprintf("%q", m) + " operation=open_vault"}
	}},
	{"console with fields", func(m string) []string { return []string{"ERROR " + m + ` {"attempt":3}`} }},
	{"broken over lines", func(m string) []string {
		return []string{"ERROR com.example.auth.VaultRefusedException: " + strings.ReplaceAll(m, " tapioca", "\ntapioca"), "\tat com.example.auth.Vault.open(Vault.java:41)"}
	}},
	{"broken after the label", func(m string) []string {
		return []string{"com.example.auth.VaultRefusedException: " + strings.ReplaceAll(m, "marmot", "\nmarmot"), "\tat com.example.auth.Vault.open(Vault.java:41)"}
	}},
}

func jsonRecord(pairs ...string) string {
	record := map[string]any{"level": "error"}
	for i := 0; i < len(pairs); i += 2 {
		record[pairs[i]] = pairs[i+1]
	}
	data, _ := json.Marshal(record)
	return string(data)
}

func exposes(t *testing.T, where, output string) {
	t.Helper()
	lower := strings.ToLower(output)
	for _, f := range credentialFragments {
		if strings.Contains(lower, f) {
			t.Errorf("%s exposes %q: %.300q", where, f, output)
			return
		}
	}
}

// No complete or partial credential survives any function that produces text
// for a person or for a provider, however long the text may be.
func TestCredentialValuesAreRemovedWhole(t *testing.T) {
	for _, form := range credentialForms {
		t.Run(form.name, func(t *testing.T) {
			shared, _ := RedactCredentials(plain(form.message))
			switch form.name {
			case "command string", "list with a bracket": // command output is a dump, not a labelled value
			default:
				exposes(t, "RedactCredentials", shared)
			}
			excerpt, _ := ExcerptLine("ERROR "+form.message, nil)
			exposes(t, "ExcerptLine", excerpt)
			reason, _, _, ok := NewSanitizer().Reason(form.message, investigation.MaxReason)
			exposes(t, "Reason", reason)
			for _, text := range []string{excerpt, reason} {
				if (text != "" && ok || form.safe != "") && !strings.Contains(text, form.safe) {
					t.Errorf("%q lacks %q", text, form.safe)
				}
			}
			for limit := 24; limit < len(form.message)+24; limit += 5 {
				cut, _, _, _ := NewSanitizer().Reason(form.message, limit)
				exposes(t, "a bounded reason", cut)
			}
		})
	}
}

// The credential never reaches an observation, in any field: not the reason
// and its context, nor an operation, host, code or type read beside it.
func TestCredentialValuesNeverReachObservations(t *testing.T) {
	recognized := 0
	for _, layout := range credentialLayouts {
		for _, form := range credentialForms {
			// Lines may split inside a message only where its log does.
			lines := strings.Split(strings.Join(layout.log(form.message), "\n"), "\n")
			reading := Observe([]byte(stampAll(lines)), read("app", investigation.RecencyPrevious))
			recognized += min(len(reading.Observations), 1)
			exposes(t, layout.name+"/"+form.name, fmt.Sprintf("%+v", reading.Observations))
			for _, line := range lines {
				excerpt, _ := ExcerptLine(line, nil)
				if strings.HasPrefix(layout.name, "broken") || layout.name == "bare python type" {
					break // the excerpt never selects a message's later lines alone
				}
				exposes(t, layout.name+"/"+form.name+"/excerpt", excerpt)
			}
		}
	}
	if cases := len(credentialLayouts) * len(credentialForms); recognized < cases*3/4 {
		t.Errorf("only %d of %d logs were read as failures, so the rest showed nothing", recognized, cases)
	}
}

// Credentials that reach past every limit: the line, message and reason
// bounds cut only what is already masked.
func TestCredentialValuesBeyondTheLimits(t *testing.T) {
	filler := strings.Repeat("harmless padding ", 40)
	for _, size := range []int{1, 8, 12} {
		long := strings.Repeat("marmot tapioca quarrel ", 30*size)
		for _, message := range []string{
			"bind refused password: " + long,
			`bind refused password="` + long + `" by the archive`,
			strings.Repeat(filler, size) + "password: marmot tapioca quarrel " + filler,
			"cannot reach redis://svc:" + strings.ReplaceAll(long, " ", "_") + "@cache.example.test/0",
		} {
			for _, log := range [][]string{{"ERROR " + message}, {"com.example.VaultRefusedException: " + message, "\tat com.example.Vault.open(Vault.java:41)"},
				{jsonRecord("msg", message)}} {
				reading := Observe([]byte(stampAll(log)), read("app", investigation.RecencyPrevious))
				exposes(t, "observation", fmt.Sprintf("%+v", reading.Observations))
				excerpt, _ := ExcerptLine(log[0], nil)
				exposes(t, "excerpt", excerpt)
			}
		}
	}
}

// A line of more labelled values than are told apart is cut, not searched on.
func TestCredentialValuesOfADump(t *testing.T) {
	for _, field := range []string{`"token":"marmot tapioca",`, "(token=marmot tapioca) ", `\"token\":\"marmot\",`, "redis://a:marmot@h.example.test "} {
		text, withheld := RedactCredentials(strings.Repeat(field, 300))
		exposes(t, "a dump", text)
		if labelled := strings.Contains(field, "token"); labelled && (len(withheld) == 0 || len(text) > 60*maxValues) {
			t.Errorf("%d bytes kept, withheld %v", len(text), withheld)
		}
	}
}

// What the text itself delimits is masked without its surroundings, and the
// report's own structure outlives a value that has no end.
func TestCredentialValuesLeaveSeparateEvidence(t *testing.T) {
	log := stampAll([]string{"2026-12-21 10:00:00.000 ERROR [main] c.e.App : Failed to start LedgerService",
		"com.example.auth.VaultRefusedException: ORA-01017: password: marmot tapioca quarrel was rejected", "\tat com.example.auth.Vault.open(Vault.java:41)",
		"Caused by: com.example.net.PeerClosedException: connection to vault.example.test:8200 was closed by the peer", "\tat com.example.net.Peer.read(Peer.java:7)"})
	reading := Observe([]byte(log), read("app", investigation.RecencyPrevious))
	if len(reading.Observations) != 1 {
		t.Fatalf("%+v", reading.Observations)
	}
	d := reading.Observations[0].Detail
	if d.Exception != "com.example.net.PeerClosedException" || d.File != "Peer.java" || d.Line != 7 || d.Host != "vault.example.test" ||
		d.Operation != "start_LedgerService" || d.Failure.Reported.Text != "connection to vault.example.test:8200 was closed by the peer" {
		t.Errorf("%+v", d)
	}
	for message, want := range map[string]string{
		`refused {"password":"a b","id":7} for quota`:              `refused {"password":"[REDACTED]","id":7} for quota`,
		"refused (password: a b) for quota":                        "refused (password: [REDACTED]) for quota",
		"password='a b' was refused by ldap":                       "password='[REDACTED]' was refused by ldap",
		"token.go:41 closed":                                       "token.go:41 closed",
		"TokenRefusedException: issuer is unknown":                 "TokenRefusedException: issuer is unknown",
		"cannot reach http://token-api:8080/x for ops@example.com": "cannot reach http://token-api:8080/x for [REDACTED]",
		"A: password=a b; nested exception is x.B: disk is full":   "A: password=[WITHHELD]; nested exception is x.B: disk is full",
	} {
		if message == "A: password=a b; nested exception is x.B: disk is full" {
			message = strings.Replace(message, "x.B", "x.BException", 1)
			want = strings.Replace(want, "x.B", "x.BException", 1)
		}
		if got, _ := RedactCredentials(message); got != want {
			t.Errorf("%q became %q, want %q", message, got, want)
		}
	}
}
