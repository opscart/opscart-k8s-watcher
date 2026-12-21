package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Runtime reports with their own fixed shape: Python tracebacks and Go
// panics or fatal errors. Source lines, local variables and goroutine
// arguments are skipped; only frame locations and the exception line are
// read.

var (
	pythonFrame = regexp.MustCompile(`^File "([^"]+)", line (\d+)`)
	goFile      = regexp.MustCompile(`^((?:/|[A-Za-z]:\\)\S+\.go):(\d+)(?:\s|$)`)
)

// traceback is one Python traceback: its innermost frame and exception.
type traceback struct {
	file string
	line int
	typ  string
	msg  string
}

// parsePython reads the chained tracebacks of a report. The first is the
// one the later ones were raised while handling or from, so it is the
// initiating exception; the last is the one finally raised.
func parsePython(lines []string) ([]traceback, bool) {
	var out []traceback
	var cur *traceback
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(t, "Traceback (most recent call last):"):
			out = append(out, traceback{})
			cur = &out[len(out)-1]
		case cur == nil:
		case pythonFrame.MatchString(t):
			m := pythonFrame.FindStringSubmatch(t)
			cur.file, cur.line = sourceFile(m[1], m[2])
		case cur.typ == "" && raw[0] != ' ' && raw[0] != '\t' && pythonExcept.MatchString(t):
			typ, msg, _ := strings.Cut(t, ":")
			cur.typ, cur.msg = safeType(typ), bound(msg)
		}
	}
	var done []traceback
	for _, tb := range out {
		if tb.typ != "" {
			done = append(done, tb)
		}
	}
	return done, len(done) > 0
}

func pythonFailure(lines []string) (failure, bool) {
	tbs, ok := parsePython(lines)
	if !ok {
		return failure{}, false
	}
	first, last := tbs[0], tbs[len(tbs)-1]
	f := failure{format: investigation.FormatPython, kind: investigation.KindException,
		exception: first.typ, file: first.file, line: first.line, chain: len(tbs), selected: first.msg}
	if len(tbs) > 1 && last.typ != first.typ {
		f.outer = last.typ
	}
	for _, tb := range tbs {
		f.context = append(f.context, tb.msg)
	}
	for _, tb := range tbs {
		if f.operation = operation(tb.msg); f.operation != "" {
			break // the nearest statement at or above the initiating exception
		}
	}
	return f, true
}

// goFailure reads a Go panic or fatal error. The message is a chain of
// wrapped errors separated by ": "; its last part is the innermost error.
// The location is the first frame outside the runtime.
func goFailure(lines []string) (failure, bool) {
	head := strings.TrimSpace(lines[0])
	f := failure{format: investigation.FormatGo, uncaught: true}
	var msg string
	switch {
	case strings.HasPrefix(head, "panic: "):
		f.kind, msg = investigation.KindPanic, strings.TrimPrefix(head, "panic: ")
	case strings.HasPrefix(head, "fatal error: "):
		f.kind, msg = investigation.KindFatal, strings.TrimPrefix(head, "fatal error: ")
	default:
		return failure{}, false
	}
	msg = bound(strings.TrimSuffix(msg, " [recovered]"))
	if strings.HasPrefix(msg, "runtime error: ") {
		f.exception = "runtime.Error"
	}
	parts := strings.Split(msg, ": ")
	f.selected, f.context = parts[len(parts)-1], []string{msg}
	f.operation = operation(msg)
	if f.operation == "" {
		if words := strings.Fields(parts[0]); len(parts) > 1 && len(words) <= 2 && verbForm(words[0]) == words[0] {
			f.operation = words[0] // "load config: ..." names the operation that failed
			if len(words) == 2 && SafeLabel(words[1]) {
				f.operation += "_" + words[1]
			}
		}
	}
	runtime := false
	for _, raw := range lines[1:] {
		t := strings.TrimSpace(raw)
		if goCall.MatchString(t) {
			runtime = strings.HasPrefix(t, "panic(") || strings.HasPrefix(t, "runtime.") || strings.HasPrefix(t, "runtime/")
			continue
		}
		if m := goFile.FindStringSubmatch(t); m != nil && !runtime && f.file == "" {
			f.file, f.line = sourceFile(m[1], m[2])
		}
	}
	return f, true
}
