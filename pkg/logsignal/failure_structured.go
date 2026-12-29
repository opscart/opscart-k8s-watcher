package logsignal

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Structured failure records: one JSON object or key=value record with the
// conventional severity, message, error, exception, stack trace and code
// fields, top level or one level nested ("error": {"type": ...}) or dotted
// ("error.type"). An embedded stack trace is read with the text parsers, so
// a JVM or Python trace logged as JSON is read like a printed one.

var (
	levelKeys         = []string{"level", "severity", "log_level", "loglevel", "lvl"}
	recordMessageKeys = []string{"message", "msg"}
	typeKeys          = []string{"error.type", "error.kind", "error.class", "error.name", "exception.type", "exception.class",
		"err.type", "exc_type", "error_type", "exception_type", "exception_class"}
	errorKeys = []string{"error.message", "exception.message", "err.message", "error_message", "err", "error", "exception"}
	stackKeys = []string{"error.stack_trace", "error.stack", "exception.stacktrace", "exception.stack_trace",
		"err.stack", "stack_trace", "stacktrace", "stack", "exc_info", "traceback"}
	// reasonKeys hold an explanation beside a general message.
	reasonKeys = []string{"reason", "cause", "error.reason", "error.cause", "error.detail", "exception.cause", "err.cause",
		"error_description", "error_reason", "failure_reason", "error.cause.message", "detail", "details"}
	codeKeys = []string{"error.code", "exception.code", "err.code", "error_code", "errorcode", "code"}
)

var (
	// klogStructured is a klog header, a quoted message and key=value pairs.
	klogStructured = regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d+\s+[^\]\s]+\] ("(?:[^"\\]|\\.)*")((?:\s+[A-Za-z_][\w.-]*=\S.*)?)$`)
	klogLevels     = map[string]string{"I": "info", "W": "warning", "E": "error", "F": "fatal"}
)

// structuredFailure reads a JSON or key=value record. structured is false
// for any other record; ok is false for a structured record that reports
// no failure, which is then not read as text.
func structuredFailure(header string) (f failure, ok, structured bool) {
	if m := klogStructured.FindStringSubmatch(header); m != nil {
		header = "level=" + klogLevels[m[1]] + " msg=" + m[2] + m[3] // a klog structured record, as logfmt
	}
	var fields map[string]string
	if strings.HasPrefix(header, "{") {
		fields, structured = flatJSON(header)
	} else {
		fields, structured, _ = LogfmtFields([]byte(header))
	}
	if !structured {
		return failure{}, false, false
	}
	get := func(keys []string) string { return firstField(fields, keys) }
	sev := severityUnknown
	if level := get(levelKeys); level != "" {
		sev = failureLevel(level)
	}
	text := func(keys []string) string { return maskMessage(get(keys)) }
	typ, errText, stack, message := get(typeKeys), text(errorKeys), text(stackKeys), text(recordMessageKeys)
	code, reason := errorLabel(get(codeKeys)), text(reasonKeys)
	local, _ := localFields(header)
	if sev == severityUnknown {
		sev = shapeLevel(local)
	}
	if message == "" && errText == "" && reason == "" && typ == "" && stack == "" {
		message, errText = recordWords(local)
		message, errText = maskMessage(message), maskMessage(errText)
	} else if errText == "" && reason == "" && stack == "" && sev == severityError {
		if _, words := recordWords(local); words != message {
			reason = maskMessage(words)
		}
	}
	if label := causeLabel(local, errText+message); label != "" && errText != "" {
		errText += " (" + label + ")"
	}
	if !explains(errText, typ) && explains(reason, "") {
		errText = reason
	}
	printed := ""
	if stack == "" && strings.Contains(errText, "\n") {
		stack, errText = errText, "" // an exception field holding a printed trace
		printed = stack
	}
	if sev == severityInformational || typ == "" && errText == "" && stack == "" && sev != severityError {
		return failure{}, false, true // an informational record is never a failure, stack or not
	}
	causes, nested := nestedCauses(header)
	switch {
	case nested:
		f, ok = textFailure(causes)
	case stack != "":
		report := strings.Split(stack, "\n")
		if headed, only := headedStack(typ, errText, report); only {
			f, ok = textFailure(inlineCauses(headed))
		}
		if !ok {
			f, ok = textFailure(inlineCauses(report))
		}
		if c := labelledCode(report); c != "" {
			f.code = c
		}
	case typ != "":
		f = failure{kind: investigation.KindException, exception: safeType(typ), chain: 1, selected: errText}
		ok = f.exception != ""
	case len(splitHeads(errText)) > 0:
		f, ok = chainFailure(inlineCauses([]string{errText}))
	}
	if !ok && errText == "" {
		errText = printed // a message of several lines, not a trace
	}
	if !ok {
		// The error field, else the message, must state the failure.
		if f, ok = recordFailure(errText, sev == severityError); !ok {
			explicit := f.kind != "" && explains(errText, "") // the error field itself says what failed
			if g, stated := recordFailure(message, sev == severityError); stated && !(explicit && g.vague) {
				f, ok = g, true
			} else {
				ok = explicit
			}
		}
		if !ok {
			return failure{}, false, true
		}
		f.stated = message
		if explains(errText, "") {
			f.stated, f.wrapper = errText, message
		}
		f.selected = strings.TrimSpace(errText + " " + message)
	} else if f.wrapper == "" {
		f.wrapper = message
	}
	if f.operation == "" {
		f.operation = operation(message)
	}
	f.context = append(f.context, message)
	if f.format == investigation.FormatUnknown {
		f.format = investigation.FormatStructured
	}
	if f.code == "" {
		f.code = code
	}
	f.warning = sev == severityWarning
	return f, true, true
}

// failureLevel reads a level name or number. It accepts the syslog, Python
// and numeric names the shared reader takes for informational ones.
func failureLevel(level string) severity {
	switch strings.ToLower(level) {
	case "err", "severe", "crit", "emerg", "emergency", "alert", "panic", "dpanic", "critical", "50", "60":
		return severityError
	case "40":
		return severityWarning
	}
	return knownSeverity([]byte(level))
}

func firstField(fields map[string]string, keys []string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(fields[k]); v != "" {
			return v
		}
	}
	return ""
}

// maxFields bounds the fields one record contributes.
const maxFields = 256

// flatJSON reads one JSON object into lower-case keys: top-level scalars
// as they are, and nested scalars, up to three levels deep, as
// "parent.key".
func flatJSON(line string) (map[string]string, bool) {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var record map[string]any
	if dec.Decode(&record) != nil || dec.More() {
		return nil, false
	}
	out := map[string]string{}
	flatten(out, "", record, 2)
	return out, true
}

func flatten(out map[string]string, prefix string, record map[string]any, depth int) { // depth: levels of nesting still read
	for _, key := range slices.Sorted(maps.Keys(record)) {
		if len(out) >= maxFields {
			return
		}
		k := prefix + strings.ToLower(key)
		if nested, ok := record[key].(map[string]any); ok {
			if depth > 0 {
				flatten(out, k+".", nested, depth-1)
			}
			continue
		}
		if s, ok := scalar(record[key]); ok {
			out[k] = s
		}
	}
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	}
	return "", false
}
