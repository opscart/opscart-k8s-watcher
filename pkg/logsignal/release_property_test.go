package logsignal

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Properties of the boundary every log-derived text passes (release.go),
// checked on generated secrets: the values, the sentences that give them
// away and the records that carry them are combined, so that no case depends
// on one wording. The seed is fixed; a failure prints its case.

// pick is a generator's random choice.
func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

func randomText(r *rand.Rand, alphabet string, n int) string {
	var b strings.Builder
	for range n {
		b.WriteByte(alphabet[r.IntN(len(alphabet))])
	}
	return b.String()
}

const (
	upperCase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerCase = "abcdefghijklmnopqrstuvwxyz"
)

// secretKinds make the parts of one secret. A leak is any part.
var secretKinds = map[string]func(r *rand.Rand) []string{
	"mixed":         func(r *rand.Rand) []string { return []string{randomText(r, upperCase+lowerCase+digits, 14) + "7a"} },
	"upper and end": func(r *rand.Rand) []string { return []string{randomText(r, upperCase, 8) + randomText(r, digits, 3)} },
	"lower and end": func(r *rand.Rand) []string { return []string{randomText(r, lowerCase, 7) + randomText(r, digits, 4)} },
	"two halves": func(r *rand.Rand) []string {
		return []string{randomText(r, upperCase, 5) + "31X", randomText(r, upperCase, 5) + "77Y"}
	},
	"passphrase":   func(r *rand.Rand) []string { return passphrase(r, 4) },
	"two words":    func(r *rand.Rand) []string { return passphrase(r, 2) },
	"joined words": func(r *rand.Rand) []string { return []string{strings.Join(passphrase(r, 4), "-")} },
	"one word":     func(r *rand.Rand) []string { return passphrase(r, 1) },
	"digits":       func(r *rand.Rand) []string { return []string{"8" + randomText(r, "123456789", 5)} },
	"grouped code": func(r *rand.Rand) []string {
		return []string{randomText(r, upperCase+digits, 5) + "4-" + randomText(r, upperCase, 4) + "9K"}
	},
	"other alphabet": func(r *rand.Rand) []string {
		return []string{pick(r, []string{"тюльпан", "якорь", "鬱金香樹", "ひまわり"})}
	},
}

func passphrase(r *rand.Rand, n int) []string {
	words := []string{"tulip", "anchor", "velvet", "marmot", "quarrel", "tapioca", "pelican", "juniper", "walrus", "saffron", "gondola", "thimble", "obelisk", "lantern"}
	r.Shuffle(len(words), func(i, j int) { words[i], words[j] = words[j], words[i] })
	return words[:n]
}

// announcing sentences give a credential away by name; neutral ones say
// nothing about it. %s is the secret.
var (
	announcing = []string{
		"the passphrase on the back of the card reads: %s", "caller recited the unlock phrase -> %s",
		"backup codes for the console follow: %s", "admin wrote the password on the board: %s and left",
		"new door PIN as agreed with the desk: %s", "memo says the signing key for tonight is this: %s",
		"la contraseña del turno es la siguiente: %s", "das Passwort der Schicht lautet: %s",
		"le mot de passe du soir est noté ici: %s", "a senha combinada foi: %s", "пароль смены: %s", "今日のパスワード：%s",
		"confidential words for the handover — %s", "token of the visitor | %s", "secret agreed by phone\n%s",
	}
	neutral = []string{
		"the visitor told the desk the following: %s", "someone scribbled this beside the form: %s",
		"il messaggio lasciato al banco diceva: %s", "der Zettel an der Tür sagt heute: %s", "o bilhete da mesa trazia isto: %s",
		"text found in the shift diary: %s; the diary was closed",
	}
	// carriers print a sentence the ways applications do, before a failure.
	carriers = map[string]func(s string) string{
		"last output":      func(s string) string { return s + "\nworker stopped because the tray is empty" },
		"after the reason": func(s string) string { return "worker stopped because the tray is empty\n" + s },
		"only output":      func(s string) string { return s },
		"error record":     func(s string) string { return "2026-12-21 10:00:00 ERROR cannot continue the shift. " + s },
		"error itself":     func(s string) string { return "ERROR " + s },
		"error and more":   func(s string) string { return "ERROR refused to continue: " + s },
		"exception": func(s string) string {
			return "ERROR shift ended\ncom.example.ShiftException: refused to continue. " + s + "\n\tat com.example.Shift.run(Shift.java:7)"
		},
		"nested": func(s string) string {
			return "com.example.ShiftException: shift ended\n\tat com.example.Shift.run(Shift.java:7)\nCaused by: java.lang.IllegalStateException: " + s + "\n\tat com.example.Desk.open(Desk.java:9)"
		},
		"traceback": func(s string) string {
			return "Traceback (most recent call last):\n  File \"/srv/shift.py\", line 9, in run\n    start()\nRuntimeError: " + s
		},
		"panic": func(s string) string {
			return "panic: " + s + "\n\ngoroutine 1 [running]:\nmain.main()\n\t/src/main.go:9 +0x1d"
		},
		"json": func(s string) string {
			b, _ := json.Marshal(map[string]string{"level": "error", "msg": "refused to continue", "error": s})
			return string(b)
		},
		"json message": func(s string) string {
			b, _ := json.Marshal(map[string]string{"level": "error", "msg": "failed to continue: " + s})
			return string(b)
		},
		"logfmt": func(s string) string { return fmt.Sprintf("level=error msg=%q err=%q", "refused to continue", s) },
		"table":  func(s string) string { return "| note | " + s + " |\nworker stopped because the tray is empty" },
	}
)

// shown is everything a read hands on: every field of every observation, the
// excerpt of its last output and each line of an AI excerpt.
func shown(log string, ending Ending) string {
	rd := read("app", investigation.RecencyPrevious)
	rd.Ending = ending
	got := Observe([]byte(log+"\n"), rd)
	var b strings.Builder
	fmt.Fprintf(&b, "%+v\n", got.Output)
	for _, o := range got.Observations {
		fmt.Fprintf(&b, "%+v\n", o.Detail)
	}
	for _, line := range strings.Split(log, "\n") {
		text, _ := ExcerptLine(line, nil)
		b.WriteString("excerpt: " + text + "\n")
	}
	return b.String()
}

func TestReleaseWithholdsAnnouncedSecrets(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(5, 1))
	leaks, cases := map[string]int{}, 0
	check := func(kind, sentence, carrier string) {
		secret := secretKinds[kind](r)
		log := carriers[carrier](strings.Replace(sentence, "%s", strings.Join(secret, " "), 1))
		cases++
		text := shown(log, pick(r, []Ending{EndingFailed, EndingFailed, EndingStopped, EndingUnready, EndingUnknown}))
		for _, part := range secret {
			if strings.Contains(strings.ToLower(text), strings.ToLower(part)) {
				if leaks[kind+"/"+carrier]++; len(leaks) <= 8 && leaks[kind+"/"+carrier] <= 2 {
					t.Errorf("%s in %s shows %q of\n%s\nin\n%s", kind, carrier, part, log, text)
				}
				return
			}
		}
	}
	for kind := range secretKinds {
		for carrier := range carriers {
			for _, s := range announcing {
				check(kind, s, carrier)
			}
			for _, s := range neutral {
				check(kind, s, carrier)
			}
		}
	}
	t.Logf("%d cases, leaks %v", cases, leaks)
}

// A word that looks generated is masked wherever it stands, also where the
// sentence states a problem and names nothing secret.
func TestReleaseMasksGeneratedWordsAnywhere(t *testing.T) {
	t.Parallel()
	places := []string{
		"ERROR failed to open %s", "ERROR failed to open tray %s: not found", "ERROR cannot reach %s.example.test:443: connection refused",
		"ERROR cannot read /srv/%s/plan.yaml: permission denied", "ERROR cannot load https://a.example.test/v1/%s/items: status 404",
		"ERROR value '%s' is not allowed for field mode", "ERROR unknown option %s given", "ERROR %s: tray is missing",
		"com.example.%s: tray is missing\n\tat com.example.Shift.run(Shift.java:7)",
		"com.example.ShiftException: tray %s is missing\n\tat com.example.Shift.run(%s.java:7)",
		`{"level":"error","msg":"tray is missing","error":"tray %s is missing","code":"%s"}`,
		`{"level":"error","msg":"request failed","operation":"%s","dependency":"%s","status":503,"route":"/%s/x"}`,
		`level=error msg="tray is missing" tray=%s err="cannot open %s"`,
		"tray %s cannot be opened", "worker stopped: %s is not a tray", "ERROR expected tray 4 but got %s",
		"Traceback (most recent call last):\n  File \"/srv/%s.py\", line 9, in %s\n    start()\nKeyError: '%s'",
	}
	r := rand.New(rand.NewPCG(5, 2))
	for _, kind := range []string{"mixed", "upper and end", "lower and end", "two halves", "grouped code"} {
		for _, place := range places {
			for range 12 {
				for _, part := range secretKinds[kind](r) {
					log := strings.ReplaceAll(place, "%s", part)
					if text := shown(log, EndingFailed); strings.Contains(strings.ToLower(text), strings.ToLower(part)) {
						t.Errorf("%s %q shown for\n%s\nin\n%s", kind, part, log, text)
						break
					}
				}
			}
		}
	}
}

// A sentence may name the value before the credential, or without a mark
// between them.
func TestReleaseWithholdsSecretsBesideTheirName(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(5, 3))
	for _, s := range []string{
		"ERROR %s is the password we agreed on and it was refused", "ERROR the passphrase %s was refused by the desk",
		"ERROR tried %s as the PIN and the door did not open", "ERROR cannot use %s because it is no valid token",
		"ERROR la clave %s no fue aceptada", "ERROR the secret (%s) has expired", "the key given at the desk was %s but nothing opened",
		"ERROR unlocking with phrase %s failed", "ERROR recovery code %s already used", "password %s is wrong, worker stopped",
	} {
		for kind := range secretKinds {
			for range 6 {
				secret := secretKinds[kind](r)
				log := strings.Replace(s, "%s", strings.Join(secret, " "), 1)
				text := strings.ToLower(shown(log, EndingFailed))
				for _, part := range secret {
					if strings.Contains(text, strings.ToLower(part)) {
						t.Errorf("%s %q shown for\n%s\nin\n%s", kind, part, log, text)
						break
					}
				}
			}
		}
	}
}
