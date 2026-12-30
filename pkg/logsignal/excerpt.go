package logsignal

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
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
	if head, fields, ok := trailingFields(line); ok {
		record, _ := h.excerptRecord(fields, rules)
		record, withheld := RedactCredentials(record)
		text, more := h.excerptLine(head, rules)
		return text + " " + record, append(more, withheld...)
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
	if kept := releaseOutbound(text, as, rules.Word); strings.Count(kept, withheldText) > strings.Count(text, withheldText) {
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
			trace := printedTrace(lines)
			if trace == "" && k.name != "trace" {
				trace = listedLines(lines[1:])
			}
			value = strings.TrimSpace(messageHead(value) + " " + trace)
		}
		if k.name == "time" {
			if at, ok := epochTime(value); ok {
				out = append(out, "time="+at)
				continue
			}
		}
		if k.name == "code" && errorForm.MatchString(value) {
			out = append(out, k.name+"="+value)
			continue
		}
		if value = releaseOutbound(omitDumps(value), reported, rules.Word); value == "" {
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

// trailingFields splits a console line that ends with its fields as a JSON
// object, as zap and similar loggers print them: "ERROR	client.go:88	reserve
// failed	{"error": "deadline exceeded"}".
func trailingFields(line string) (head, fields string, ok bool) {
	at := strings.Index(line, "\t{\"")
	if at <= 0 || !strings.HasSuffix(strings.TrimSpace(line), "}") || namesCredential(line[:at]) {
		return "", "", false
	}
	head, fields = line[:at], strings.TrimSpace(line[at:])
	_, ok = flatJSON(fields)
	return head, fields, ok
}

// maxListed bounds the further lines of one message.
const maxListed = 6

// listedLines are the further lines of a message that is no trace, such as
// the errors a parser or an API client lists under its first line. Each
// stays a clause of its own.
func listedLines(lines []string) string {
	var out strings.Builder
	n := 0
	for _, line := range lines {
		if line = strings.TrimLeft(strings.TrimSpace(line), "*- \t"); line == "" || ExcerptFrame(line) != "" {
			continue
		}
		if n++; n > maxListed {
			break
		}
		out.WriteString("| " + line + " ")
	}
	return strings.TrimSpace(out.String())
}

var epochForm = regexp.MustCompile(`^(\d{10})(?:\d{3}|\.\d{1,9})?$`)

// epochTime is the value of a time field that counts seconds or
// milliseconds, as a date. Its digits alone would look like an identifier.
func epochTime(value string) (string, bool) {
	m := epochForm.FindStringSubmatch(value)
	if m == nil {
		return "", false
	}
	seconds, err := strconv.ParseInt(m[1], 10, 64)
	if at := time.Unix(seconds, 0).UTC(); err == nil && at.Year() >= 2015 && at.Year() < 2100 {
		return at.Format(time.RFC3339), true
	}
	return "", false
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
