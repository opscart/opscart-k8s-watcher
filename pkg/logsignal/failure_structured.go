package logsignal

import (
	"bytes"
	"encoding/json"
	"regexp"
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
	get := func(keys []string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(fields[k]); v != "" {
				return v
			}
		}
		return ""
	}
	sev := severityUnknown
	if level := get(levelKeys); level != "" {
		sev = knownSeverity([]byte(level))
	}
	typ, errText, stack, message := get(typeKeys), get(errorKeys), get(stackKeys), get(recordMessageKeys)
	code := safeCode(get(codeKeys))
	if stack == "" && strings.Contains(errText, "\n") {
		stack, errText = errText, "" // an exception field holding a printed trace
	}
	if sev == severityInformational || typ == "" && errText == "" && stack == "" && sev != severityError {
		return failure{}, false, true // an informational record is never a failure, stack or not
	}
	switch {
	case stack != "":
		f, ok = textFailure(strings.Split(stack, "\n"))
	case typ != "":
		f = failure{kind: investigation.KindException, exception: safeType(typ), chain: 1, selected: errText}
		ok = f.exception != ""
	case len(splitHeads(errText)) > 0:
		f, ok = chainFailure([]string{errText})
	}
	if !ok {
		// The error field, else the message, must state the failure.
		if f, ok = recordFailure(errText, sev == severityError); !ok {
			f, ok = recordFailure(message, sev == severityError)
		}
		if !ok {
			return failure{}, false, true
		}
		f.selected = strings.TrimSpace(errText + " " + message)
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

// flatJSON reads one JSON object into lower-case keys: top-level scalars
// as they are, and the scalars of a nested object as "parent.key".
func flatJSON(line string) (map[string]string, bool) {
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var record map[string]any
	if dec.Decode(&record) != nil || dec.More() {
		return nil, false
	}
	out := map[string]string{}
	for k, v := range record {
		k = strings.ToLower(k)
		if nested, ok := v.(map[string]any); ok {
			for nk, nv := range nested {
				if s, ok := scalar(nv); ok {
					out[k+"."+strings.ToLower(nk)] = s
				}
			}
			continue
		}
		if s, ok := scalar(v); ok {
			out[k] = s
		}
	}
	return out, true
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
