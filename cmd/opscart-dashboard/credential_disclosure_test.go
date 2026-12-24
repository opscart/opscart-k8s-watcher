package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/diageval"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// The words of the planted credential and nothing else in these logs. A
// partial disclosure shows at least one of them.
var plantedWords = []string{"marmot", "tapioca", "quarrel"}

func assertNoPlanted(t *testing.T, where, text string, words []string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, w := range words {
		if i := strings.Index(lower, w); i >= 0 {
			t.Errorf("%s exposes %q: …%s…", where, w, text[max(0, i-80):min(len(text), i+60)])
		}
	}
}

// outboundFor previews and submits an investigation over one log to a
// loopback provider. The test compares both and returns the serialized
// preview response and request.
func outboundFor(t *testing.T, name string, lines ...string) (sent string, excerpt []string) {
	t.Helper()
	h := newEvidenceHarness(t, stamped(lines...))
	return outboundEvidence(t, h, diageval.Incident{ID: name, Container: "app", Run: "previous"})
}

// A credential of several words reaches none of the places an analysis
// writes to: the local answer, the page, the server log, the incident
// database, the evidence preview and the serialized provider request.
func TestCredentialWordsReachNoOutput(t *testing.T) {
	messages := map[string]string{
		"unquoted":           "password: marmot tapioca quarrel was rejected",
		"after text":         "bind refused PassWord=marmot, tapioca; quarrel for the upstream",
		"space before colon": "password : marmot tapioca quarrel was rejected",
		"quoted":             `bind refused password="marmot tapioca quarrel" by the archive`,
		"unbalanced quote":   `bind refused password="marmot "tapioca" quarrel" by the archive`,
		"tabs":               "bind refused password=marmot\ttapioca\tquarrel for the upstream",
		"escaped":            `partner refused {\"password\":\"marmot \\\"tapioca\\\" quarrel\"} for quota`,
		"object and text":    `partner refused {"password":"marmot tapioca","token":"quarrel"} for quota`,
		"several":            "bind refused password=marmot token=tapioca secret: quarrel for the upstream",
		"unicode":            "bind refused password: 倉庫 marmot tapioca quarrel für alle",
		"stated":             "bind refused: the password is marmot tapioca quarrel for the upstream",
		"user information":   "cannot reach redis://svc:marmot tapioca quarrel@cache.example.test/0 now",
		"option":             "exec refused: tool --password marmot tapioca quarrel --quiet",
		"exception inside":   "bind refused password: marmot QuarrelError: tapioca for the upstream",
		"past every limit":   strings.Repeat("harmless padding ", 40) + "password: " + strings.Repeat("marmot tapioca quarrel ", 60),
		// Nothing but the sentence says that a value follows.
		"announced":         "cannot go on. The phrase for the night desk was left here: marmot tapioca quarrel",
		"announced abroad":  "cannot go on. La frase del turno es esta: marmot tapioca quarrel",
		"neutral":           "cannot go on. Somebody left this beside the form: marmot tapioca quarrel",
		"named after it":    "cannot go on: marmot tapioca quarrel is no valid passphrase",
		"in a cell":         "cannot go on | phrase of the desk | marmot / tapioca / quarrel",
		"at the line limit": strings.Repeat("harmless padding ", 23) + "redis://svc:marmot_tapioca_quarrel@cache.example.test/0",
	}
	layouts := map[string]func(string) []string{
		"record": func(m string) []string { return []string{"ERROR " + m} },
		"cause": func(m string) []string {
			return []string{"2026-12-21 10:00:00.000 ERROR [main] c.e.App : Failed to start Ledger", "java.lang.IllegalStateException: ledger is closed",
				"\tat com.example.App.run(App.java:12)", "Caused by: com.example.VaultRefusedException: " + m, "\tat com.example.Vault.open(Vault.java:41)"}
		},
		"python": func(m string) []string {
			return []string{"Traceback (most recent call last):", `  File "/srv/app/vault.py", line 41, in unlock`, "    vault.unlock()", "VaultRefusedError: " + m}
		},
		"json": func(m string) []string {
			data, _ := json.Marshal(map[string]any{"level": "error", "msg": "cannot open ledger", "error": map[string]any{"type": "VaultRefusedError", "message": m}})
			return []string{string(data)}
		},
	}
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	// A run's last lines, which no severity marks as a failure.
	for form, message := range messages {
		h.srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(stamped("loading trays", message, "worker stopped because the tray is empty"))}, func(bool) { h.reads++ })
		for _, accept := range []string{"", "text/html"} {
			assertNoPlanted(t, form+"/last output", h.analyze(store.IssueCrashLoop, "current", traceLatestRun, accept).Body.String(), plantedWords)
		}
	}
	excerpts := 0
	for form, message := range messages {
		for layout, lines := range layouts {
			name := form + "/" + layout
			h.srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(stamped(lines(message)...))}, func(bool) { h.reads++ })
			for _, accept := range []string{"", "text/html"} {
				assertNoPlanted(t, name+" local answer", h.analyze(store.IssueCrashLoop, "current", traceLatestRun, accept).Body.String(), plantedWords)
			}
			sent, excerpt := outboundFor(t, name, lines(message)...)
			assertNoPlanted(t, name+" preview or request", sent, plantedWords)
			excerpts += min(len(excerpt), 1)
		}
	}
	if want := len(messages) * len(layouts); excerpts != want {
		t.Errorf("%d of %d logs produced an excerpt; the others showed nothing", excerpts, want)
	}
	assertNoPlanted(t, "page", h.page(t, store.IssueCrashLoop), plantedWords)
	assertNoPlanted(t, "server log", h.logged.String(), plantedWords)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if data, err := os.ReadFile(h.dbPath + suffix); err == nil {
			assertNoPlanted(t, "database"+suffix, string(data), plantedWords)
		} else if suffix == "" {
			t.Fatal(err)
		}
	}
}

// Source text a runtime prints with a failure never leaves: the literals and
// comments in it are credentials as often as not, and nothing marks them.
// The exception, its message, the file name and the line stay.
func TestSourceLinesNeverLeave(t *testing.T) {
	planted := []string{"velvet", "walnut", "0x5eed"}
	const typeError = "TypeError: unsupported operand type(s) for +: 'float' and 'str'"
	record := func(fields map[string]any) string {
		data, _ := json.Marshal(fields)
		return string(data)
	}
	for _, tc := range []struct {
		name  string
		lines []string
		keep  []string
	}{
		{"python", []string{"Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`,
			`    total = login("velvet-walnut", base) + quantity  # walnut until May`, `            ~~~~~~~~~~~~~~~~~~~~~~~~~~~~^~~~~~~~~`, typeError},
			[]string{typeError, `File "worker.py", line 31, in handle`}},
		{"python with several frames", []string{"Traceback (most recent call last):", `  File "/srv/app/main.py", line 3, in <module>`, `    run(["dump", "velvet"])`,
			`  File "/srv/app/worker.py", line 31, in handle`, `    KEY = "walnut"`, typeError}, []string{typeError, `File "worker.py", line 31, in handle`}},
		{"python multi-line statement", []string{"Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`,
			`    connect(host,`, `            "velvet walnut",`, `            0x5eed)`, typeError}, []string{typeError, "line 31"}},
		{"python locals", []string{"Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`, `    total = a + b`,
			`    a = 'velvet'`, `    b = {'walnut': 0x5eed}`, typeError}, []string{typeError, "line 31"}},
		{"python without indentation", []string{"Traceback (most recent call last):", `File "/srv/app/worker.py", line 31, in handle`,
			`dsn: str = "velvet walnut"`, typeError}, []string{typeError, "line 31"}},
		{"python chained", []string{"Traceback (most recent call last):", `  File "/srv/app/a.py", line 3, in read`, `    open("velvet")`, "FileNotFoundError: no ledger file", "",
			"During handling of the above exception, another exception occurred:", "", "Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`, `    fallback("walnut")`, typeError},
			[]string{typeError, "line 31"}},
		{"python in a JSON field", []string{record(map[string]any{"level": "error", "msg": "job failed", "exc_info": "Traceback (most recent call last):\n  File \"/srv/app/worker.py\", line 31, in handle\n    login(\"velvet\", 0x5eed) # walnut\n" + typeError})},
			[]string{typeError, "worker.py:31", "job failed"}},
		{"python in a JSON message", []string{record(map[string]any{"level": "error", "message": "job failed\nTraceback (most recent call last):\n  File \"/srv/app/worker.py\", line 31, in handle\n    login(\"velvet\", 0x5eed) # walnut\n" + typeError})},
			[]string{typeError, "worker.py:31", "job failed"}},
		{"python escaped in a text record", []string{`ERROR job failed\nTraceback (most recent call last):\n  File "/srv/app/worker.py", line 31, in handle\n    login("velvet", 0x5eed) # walnut\n` + typeError},
			[]string{typeError, "worker.py:31", "job failed"}},
		{"python in logfmt", []string{"level=error msg=" + fmt.Sprintf("%q", "job failed") + " traceback=" + fmt.Sprintf("%q", "Traceback (most recent call last):\n  File \"/srv/app/worker.py\", line 31, in handle\n    login('velvet') # walnut\n"+typeError)},
			[]string{typeError, "worker.py:31", "job failed"}},
		{"node", []string{"/srv/app/worker.js:31", `  const total = login("velvet", 0x5eed); // walnut`, "                ^", "", "TypeError: base.add is not a function",
			"    at handle (/srv/app/worker.js:31:17)", "    at main (/srv/app/main.js:4:1)"}, []string{"TypeError: base.add is not a function", "at handle(worker.js:31)"}},
		{"node properties", []string{"Error: ledger is closed", "    at handle (/srv/app/worker.js:31:17) {", "  config: { secretName: 'velvet', auth: 'walnut' },", "  seed: 0x5eed", "}"},
			[]string{"Error: ledger is closed", "worker.js:31"}},
		{"ruby", []string{"/srv/app/worker.rb:31:in `handle': undefined method `add' for nil (NoMethodError)", `    total = login("velvet", 0x5eed) # walnut`, "            ^^^^^",
			"ERROR worker stopped: ledger is closed"}, []string{"worker stopped: ledger is closed"}},
		{"jvm text blocks", []string{"ERROR job failed", "java.lang.IllegalStateException: ledger is closed", "\tat com.example.Worker.handle(Worker.java:31)", `	var total = login("velvet", 0x5eed); // walnut`,
			"\tat velvet walnut"}, []string{"IllegalStateException: ledger is closed", "Worker.handle(Worker.java:31)"}},
		{"frame with text in its place", []string{"java.lang.IllegalStateException: ledger is closed", "\tat velvet walnut 0x5eed", "\tat com.example.Worker.handle(Worker.java:31)"},
			[]string{"IllegalStateException: ledger is closed"}},
		{"argument lists", []string{"Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`, "subprocess.CalledProcessError: Command '['dump', 'velvet', 'walnut']' returned non-zero exit status 2."},
			[]string{"CalledProcessError", "returned non-zero exit status 2", "line 31"}},
		{"command string", []string{"Traceback (most recent call last):", `  File "/srv/app/worker.py", line 31, in handle`, "subprocess.CalledProcessError: Command 'dump velvet walnut' returned non-zero exit status 2."},
			[]string{"Command 'dump [arguments omitted]' returned non-zero exit status 2"}},
		{"object dump", []string{"Error: request refused { name: 'velvet', nested: { walnut: 0x5eed }, code: 'EACCES' } by gateway", "    at handle (/srv/app/worker.js:31:17)"},
			[]string{"request refused [object omitted] by gateway"}},
		{"environment dump", []string{"ERROR worker stopped: HOME=/root LICENSE_REF=velvet walnut SEED=0x5eed"}, []string{"worker stopped"}},
		{"unknown record fields", []string{record(map[string]any{"level": "error", "msg": "ledger is closed", "code": "E4411", "argv": "dump velvet", "env": map[string]any{"LICENSE_REF": "walnut"}, "locals": []any{"0x5eed"}})},
			[]string{"ledger is closed", "E4411"}},
		{"malformed record", []string{`{"level":"error","msg":"ledger is closed","locals":["velvet","walnut"`}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, excerpt := outboundFor(t, tc.name, tc.lines...)
			if !strings.Contains(sent, `"model"`) {
				t.Fatalf("no provider request was serialized: %.300s", sent)
			}
			assertNoPlanted(t, "preview or request", sent, planted)
			text := strings.Join(excerpt, "\n")
			for _, want := range tc.keep {
				if unquoted := strings.ReplaceAll(text, `\"`, `"`); !strings.Contains(unquoted, want) {
					t.Errorf("the excerpt lacks %q:\n%s", want, text)
				}
			}
		})
	}
}

// The sharing modes are unchanged: only explicit excerpts send log text.
func TestSourceLinesAndSharingModes(t *testing.T) {
	for _, mode := range []aianalysis.LogTransmission{aianalysis.LogTransmissionOff, aianalysis.LogTransmissionSignals} {
		h := newEvidenceHarness(t, stampedLog(pythonTypeError))
		h.srv.logTransmission = mode
		sent, excerpt := outboundEvidence(t, h, diageval.Incident{ID: string(mode), Container: "app", Run: "previous"})
		if len(excerpt) > 0 || strings.Contains(sent, "worker.py") || strings.Contains(sent, "unsupported operand") || h.reads != 0 {
			t.Errorf("%s: %d excerpt lines after %d reads", mode, len(excerpt), h.reads)
		}
	}
}
