package logsignal

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// One line of an authorized log excerpt. The operator has allowed failure
// context to leave the cluster, not the program's own text: a line keeps
// what went wrong and where, and never source code, comments, argument
// lists, object properties or environments, because nothing in them tells a
// literal secret from a constant.

// ExcerptLine sanitizes one selected log line and says why any part of it
// was withheld. A JSON or key=value record is reduced to its conventional
// fields. It is empty when nothing of the line may be shared.
// rules may be nil.
func ExcerptLine(line string, rules *ExcerptRules) (string, []string) {
	if rules == nil {
		rules = &ExcerptRules{}
	}
	var h holder
	text, withheld := h.excerptLine(plain(free(line)), rules)
	return h.restore(text), withheld
}

func (h *holder) excerptLine(line string, rules *ExcerptRules) (string, []string) {
	if record, ok := h.excerptRecord(line, rules); ok {
		return RedactCredentials(record) // its values passed release one by one
	}
	// Labels first: a dump may be all that marks where a value ends.
	line, unclear, _ := maskCredentials(h.take(line, rules.Fixed))
	if head, rest, escaped := strings.Cut(line, `\n`); escaped {
		line = strings.TrimSpace(head + " " + printedTrace(strings.Split(rest, `\n`)))
	}
	line = h.take(line, rules.Named)
	text, withheld := RedactCredentials(omitDumps(line))
	as := printed
	if marksFailure(line) {
		as = reported
	}
	if kept := releaseOutbound(text, as); strings.Count(kept, withheldText) > strings.Count(text, withheldText) {
		text, unclear = kept, true
	} else {
		text = kept
	}
	if unclear && len(withheld) == 0 {
		withheld = append(withheld, WithheldBoundary)
	}
	return text, withheld
}

// marksFailure reports a line that itself says it is part of a failure: by
// its severity, or as a line a runtime prints around an exception. A line
// that merely stands beside one has no such claim.
func marksFailure(line string) bool {
	t := strings.TrimSpace(line)
	sev := reportSeverity(t)
	return sev == severityError || sev == severityWarning || runtimeLine(t)
}

// excerptKeys are the fields an excerpt keeps of a structured record, by the
// name it gives them, in this order.
var excerptKeys = []struct {
	name string
	keys []string
}{
	{"time", []string{"time", "ts", "timestamp", "@timestamp"}}, {"level", levelKeys}, {"logger", []string{"logger", "component"}},
	{"msg", recordMessageKeys}, {"type", typeKeys}, {"error", errorKeys}, {"reason", reasonKeys}, {"trace", stackKeys}, {"code", codeKeys},
	{"operation", []string{"operation"}}, {"dependency", []string{"dependency"}}, {"direction", []string{"direction"}},
	{"method", []string{"method"}}, {"status", []string{"status", "status_code"}},
}

// excerptRecord is a structured record as key=value pairs, without the
// fields it does not recognize.
func (h *holder) excerptRecord(line string, rules *ExcerptRules) (string, bool) {
	var fields map[string]string
	ok := false
	if strings.HasPrefix(line, "{") {
		if fields, ok = flatJSON(line); !ok {
			return omittedObject, true // a cut or malformed object: nothing says which value is which
		}
	} else if fields, ok, _ = LogfmtFields([]byte(line)); !ok {
		return "", false
	}
	var out []string
	for _, k := range excerptKeys {
		value := firstField(fields, k.keys)
		if value == "" {
			continue
		}
		lines := strings.Split(maskMessage(h.take(free(value), rules.Fixed)), "\n")
		for i := range lines {
			lines[i] = h.take(lines[i], rules.Named)
		}
		value = lines[0]
		if k.name == "trace" || len(lines) > 1 {
			value = strings.TrimSpace(messageHead(value) + " " + printedTrace(lines))
		}
		if k.name == "code" && errorForm.MatchString(value) {
			out = append(out, k.name+"="+value)
			continue
		}
		if value = releaseOutbound(omitDumps(value), reported); value == "" {
			continue
		}
		if strings.ContainsAny(value, " \"=") {
			value = strconv.Quote(value)
		}
		out = append(out, k.name+"="+value)
	}
	if len(out) == 0 {
		return omittedObject, true
	}
	return strings.Join(out, " "), true
}

// messageHead is the first line of a message, unless the trace it starts
// says the same.
func messageHead(line string) string {
	t := strings.TrimSpace(line)
	if runtimeLine(t) {
		return ""
	}
	return t
}

// printedTrace is the exception, message and location of a trace printed
// inside one line or field, or nothing when lines hold no exception.
func printedTrace(lines []string) string {
	lines = maskReport(lines)
	f, ok := textFailure(lines)
	if tbs, python := parsePython(lines); ok && python {
		// The excerpt names the first exception raised, whichever one explains the failure.
		i := slices.IndexFunc(tbs, func(tb traceback) bool { return !tb.bare })
		if i < 0 {
			return ""
		}
		f = failure{exception: tbs[i].typ, selected: tbs[i].msg, file: tbs[i].file, line: tbs[i].line}
	}
	if !ok || f.exception == "" || f.unqualified {
		return ""
	}
	out := strings.TrimSpace(f.exception + ": " + f.message())
	if f.file != "" {
		out += " (" + f.file + ":" + strconv.Itoa(f.line) + ")"
	}
	return out
}

var (
	// frameCall is the called name of a JVM, .NET or Node.js frame.
	frameCall = regexp.MustCompile(`^at (?:async )?((?:new )?[\w$.<>/@~\x60+-]+)`)
	// pythonScope is the function a traceback frame names.
	pythonScope = regexp.MustCompile(`^File "[^"]+", line \d+, in ([\w<>.]+)`)
)

// ExcerptFrame is a stack frame's call, source file name and line. It is
// empty for any other line that takes a frame's place, such as the source
// statement a traceback prints under it.
func ExcerptFrame(line string) string {
	t := strings.TrimSpace(plain(line))
	if m := pythonFrame.FindStringSubmatch(t); m != nil {
		file, n := sourceFile(m[1], m[2])
		if file == "" {
			return ""
		}
		out := "File " + strconv.Quote(file) + ", line " + strconv.Itoa(n)
		if scope := pythonScope.FindStringSubmatch(t); scope != nil {
			out += ", in " + scope[1]
		}
		return out
	}
	var c chain
	c.links = []link{{}}
	if !strings.HasPrefix(t, "at ") || !c.frame(t, 0) {
		return ""
	}
	file, n := c.links[0].file, c.links[0].line
	m := frameCall.FindStringSubmatch(t)
	switch {
	case m == nil || file == "" && !jvmBare.MatchString(t):
		return ""
	case file == "":
		return "at " + m[1]
	case strings.Contains(m[1], "/") && strings.HasSuffix(m[1], file): // a frame that is only a location
		return "at " + file + ":" + strconv.Itoa(n)
	}
	return "at " + m[1] + "(" + file + ":" + strconv.Itoa(n) + ")"
}
