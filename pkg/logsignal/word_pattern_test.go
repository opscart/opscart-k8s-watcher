package logsignal

import (
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"regexp/syntax"
	"strconv"
	"strings"
	"testing"
)

// wordPatterns are the patterns that run only on text holding one of their
// words. TestPatternWords fails when one is missing here.
func wordPatterns() map[string]wordPattern {
	out := map[string]wordPattern{
		"applicationStarted": applicationStarted, "serverStarted": serverStarted, "readyForTraffic": readyForTraffic,
		"gracefulShutdown": gracefulShutdown, "severityField": severityField, "failedVerb": failedVerb,
		"startingText": startingText, "startupDone": startupDone, "shutdownThread": shutdownThread,
		"shutdownMarker": shutdownMarker, "recoveryText": recoveryText, "quoted": quoted, "carriesOn": carriesOn,
		"workText": workText, "productText": productText, "cutAddress": cutAddress, "attemptPhrase": attemptPhrase,
		"attempt": attempt, "plainHost": plainHost, "environWords": environWords,
	}
	for i, s := range statedCode {
		out["statedCode"+strconv.Itoa(i)] = s.re
	}
	return out
}

// anything stands in a skeleton for text that is not fixed.
const anything = "\x00"

// skeletons lists what a pattern can match: every alternative, with anything
// where the text is not fixed. Runs of fixed text stay joined.
func skeletons(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return []string{""}
	case syntax.OpCapture:
		return skeletons(re.Sub[0])
	case syntax.OpQuest:
		return append([]string{""}, skeletons(re.Sub[0])...)
	case syntax.OpPlus:
		return joined([]string{anything}, skeletons(re.Sub[0]))
	case syntax.OpRepeat:
		if re.Min > 0 {
			return joined(skeletons(re.Sub[0]), []string{anything})
		}
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			out = append(out, skeletons(s)...)
		}
		return out
	case syntax.OpConcat:
		out := []string{""}
		for _, s := range re.Sub {
			out = joined(out, skeletons(s))
		}
		return out
	case syntax.OpCharClass:
		var out []string
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if out = append(out, string(r)); len(out) > 16 {
					return []string{anything}
				}
			}
		}
		return out
	}
	return []string{anything}
}

func joined(a, b []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range a {
		for _, y := range b {
			if s := x + y; !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// TestPatternWords derives from the syntax of each pattern that it cannot
// match a text without one of its words.
func TestPatternWords(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	declared := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "word_pattern.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		declared += strings.Count(string(src), "withWords(")
	}
	if n := len(wordPatterns()); n != declared {
		t.Errorf("%d patterns are checked, %d are declared", n, declared)
	}
	for name, p := range wordPatterns() {
		if len(p.words) == 0 {
			continue
		}
		parsed, err := syntax.Parse(p.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range skeletons(parsed) {
			if p.fold {
				s = strings.ToLower(strings.NewReplacer("ſ", "s").Replace(s))
			}
			if !containsAny(s, p.words...) {
				t.Errorf("%s can match %q, which holds none of its words", name, s)
			}
		}
		for _, w := range p.words {
			if p.fold && w != strings.ToLower(w) {
				t.Errorf("%s: %q is not in lower case", name, w)
			}
		}
	}
}

// TestPatternWordsChangeNoMatch compares each pattern with and without its
// words on texts that hold them in every case, place and length.
func TestPatternWordsChangeNoMatch(t *testing.T) {
	var parts []string
	for _, p := range wordPatterns() {
		parts = append(parts, p.words...)
	}
	parts = append(parts, "", " ", "\t", "\r", "=", ":", "://", "[", "]", "'", `"`, "`", "{", "}", "(", ")", "-", "/", "\\n", "\n", ",", ".", "_",
		"é", "ſ", "K", "İ", "\xff", "日本", "WARN", "INFO", "x", "9", "42", "application", "port", "to", "in", "the", "seconds", "up", "with", "without it", "anyway",
		"fatal", "critical", "user:pw@host", "db.svc:5432", "10.0.0.1:80", "DB_URL", "java.lang.IllegalStateException", "Error", "E11000", "ORA-01017",
		"DISPLAYED", "42703", "in environment", "variable", "connections", "hook", "ShutdownHook", "successfully", "signal", "worker", "eſtablished", "sKipping it")
	// One text that each of the rarer patterns matches.
	examples := []string{"started orders-application in 2.5 seconds", "application started successfully", "tomcat started on port 80",
		"ready to accept connections", "graceful shutdown", "shutting down gracefully", `{"level": "error"}`, "severity=warn", "loglevel=info",
		"starting the orders service", "with pid 7", "[ApplicationShutdownHook]", "https://user:", "https://user:pw", "x: ORA-01017: y",
		"(AccessDenied) when calling", "api error AccessDenied: x", "SQLSTATE[42P01", "error code: 17", "reply-code=404", "code=42703",
		"ENOTFOUND db.svc.local", "lookup db.svc.local"}
	parts = append(parts, examples...)
	r := rand.New(rand.NewSource(1))
	texts := append([]string{""}, examples...)
	for range 2000 {
		var b strings.Builder
		for range 1 + r.Intn(9) {
			w := parts[r.Intn(len(parts))]
			switch r.Intn(4) {
			case 0:
				w = strings.ToUpper(w)
			case 1:
				w = strings.Title(w) //nolint:staticcheck // any mixed case will do
			}
			b.WriteString(w)
			b.WriteString([]string{" ", " ", "", "  "}[r.Intn(4)])
		}
		texts = append(texts, b.String())
	}
	for i := range 40 { // long records, with what they say at any place
		size := 300
		if i%10 == 0 {
			size = 9000 // near the longest record; every pattern scans it several times
		}
		long := strings.Repeat("abc de ", size)
		at := r.Intn(len(long))
		texts = append(texts, long[:at]+" "+texts[1+i%len(examples)]+" "+long[at:])
	}
	for name, p := range wordPatterns() {
		matched := 0
		for _, s := range texts {
			want := p.re.FindAllStringSubmatchIndex(s, 4)
			if got := p.FindAllStringSubmatchIndex(s, 4); !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: %v with its words and %v without on %.200q", name, got, want, s)
			}
			if p.MatchString(s) != (want != nil) || !reflect.DeepEqual(p.FindStringSubmatch(s), p.re.FindStringSubmatch(s)) ||
				!reflect.DeepEqual(p.FindAllStringSubmatch(s, 4), p.re.FindAllStringSubmatch(s, 4)) ||
				p.ReplaceAllString(s, " ") != p.re.ReplaceAllString(s, " ") {
				t.Fatalf("%s differs on %.200q", name, s)
			}
			if want != nil {
				matched++
			}
		}
		if matched == 0 {
			t.Errorf("no text matches %s, so nothing was compared", name)
		}
	}
}
