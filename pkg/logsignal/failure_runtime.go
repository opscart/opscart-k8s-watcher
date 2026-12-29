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
	bare bool // typ lost its package, which was not safe to show
	// environ: its innermost frame is the runtime reading the environment
	environ bool
	// handling: it was raised while the one before it was being handled,
	// which does not make that one its cause.
	handling bool
}

// parsePython reads the chained tracebacks of a report in the order they
// were raised; the last ended the work.
func parsePython(lines []string) ([]traceback, bool) {
	var out []traceback
	var cur *traceback
	open := false     // cur's message may continue
	handling := false // the next traceback was raised while handling cur
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(t, "Traceback (most recent call last):"):
			out, open, handling = append(out, traceback{handling: handling}), false, false
			cur = &out[len(out)-1]
		case cur == nil:
		case strings.HasPrefix(t, "During handling of the above exception"):
			handling = true
		case pythonFrame.MatchString(t):
			m := pythonFrame.FindStringSubmatch(t)
			cur.file, cur.line = sourceFile(m[1], m[2])
			cur.environ = environFrame.MatchString(t)
		case cur.typ == "" && t != "" && raw[0] != ' ' && raw[0] != '\t' && pythonExcept.MatchString(t):
			typ, msg, _ := strings.Cut(t, ":")
			cur.typ, cur.msg, open = safeType(typ), bound(msg), true
			if cur.typ == "" {
				cur.typ, cur.bare = safeType(simpleName(typ)), true
			}
		case open && t != "" && !pythonMarker.MatchString(t):
			cur.msg = bound(cur.msg + " " + t) // a message of several lines
		}
	}
	var done []traceback
	handling = false
	for _, tb := range out {
		tb.handling = tb.handling || handling // one without an exception links those around it
		if handling = tb.handling; tb.typ != "" {
			done, handling = append(done, tb), false
		}
	}
	return done, len(done) > 0
}

// explaining is the traceback whose exception says why the program failed,
// and from is the first of its causes: the final exception, or the first of
// those that Python names as its direct cause. One that was only being handled
// is no cause. When the first cause has no message, the next with one explains
// the failure. Type, location and message are always taken together, so no
// exception is shown with the reason of another.
func explaining(tbs []traceback) (at, from int) {
	for i := len(tbs) - 1; i > 0; i-- {
		if tbs[i].handling {
			from = i
			break
		}
	}
	for i, tb := range tbs[from:] {
		if explains(tb.msg, tb.typ) {
			return from + i, from
		}
	}
	return from, from
}

func pythonFailure(lines []string) (failure, bool) {
	tbs, ok := parsePython(lines)
	if !ok {
		return failure{}, false
	}
	at, from := explaining(tbs)
	first, last := tbs[at], tbs[len(tbs)-1]
	f := failure{format: investigation.FormatPython, kind: investigation.KindException,
		exception: first.typ, file: first.file, line: first.line, chain: len(tbs), selected: first.msg}
	if name, ok := first.environLookup(); ok {
		f.variable, f.lookup = name, investigation.LookupRuntime
	}
	if last.typ != first.typ {
		f.outer = last.typ
	}
	if at > 0 {
		f.inner = tbs[0].typ
	}
	if len(tbs) > 1 {
		if at < len(tbs)-1 {
			f.wrapper = last.msg
		}
	} else if header := strings.TrimSpace(lines[0]); appPrefix.MatchString(header) {
		f.wrapper = recordBody(header)
	}
	for _, tb := range tbs[from:] {
		f.context = append(f.context, tb.msg)
	}
	for _, tb := range tbs[from:] {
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
	f.selected, f.stated, f.context = parts[len(parts)-1], msg, []string{msg}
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

// rustPanic is the header of a Rust panic; newer runtimes print the message
// on the next line, older ones inside the header.
var rustPanic = regexp.MustCompile(`^thread '[^']*'(?: \(\d+\))? panicked at (?:'(.*)', )?(\S+?):(\d+):\d+:?$`)

func rustFailure(lines []string) (failure, bool) {
	m := rustPanic.FindStringSubmatch(strings.TrimSpace(lines[0]))
	if m == nil {
		return failure{}, false
	}
	msg := m[1]
	if msg == "" && len(lines) > 1 {
		msg = strings.TrimSpace(lines[1])
	}
	f := failure{kind: investigation.KindPanic, uncaught: true, selected: bound(msg), operation: operation(msg), context: []string{msg}}
	f.file, f.line = sourceFile(m[2], m[3])
	return f, true
}

// bannerText is the message of a record that prints it below its header: the
// paragraph a "Description:" or "Reason:" line introduces, else the first
// lines that are not decoration.
func bannerText(lines []string) string {
	var plain []string
	labelled := false
	for _, raw := range lines {
		t := strings.TrimSpace(raw)
		switch {
		case strings.Trim(t, "*=-#+ ") == "":
			continue
		case bannerLabel.MatchString(t):
			labelled, plain = true, nil
			continue
		case labelled && strings.HasSuffix(t, ":"), frameStart.MatchString(t):
			return bound(strings.Join(plain, " "))
		}
		if plain = append(plain, t); len(plain) == 6 {
			break
		}
	}
	return bound(strings.Join(plain, " "))
}

var bannerLabel = regexp.MustCompile(`(?i)^(?:description|reason|cause|details?|problem):$`)
