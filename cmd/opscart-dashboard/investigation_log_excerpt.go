package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

const maxLogExcerptBytes = 384

var javaFailure = regexp.MustCompile(`^(Caused by: |Suppressed: )?(?:[a-zA-Z_$][[:word:]$]*\.)*([A-Z][a-zA-Z0-9$]{0,70}(?:Exception|Error|Failure))(?::|$)`)

// sanitizedLogExcerpt retains evidence from recognized log structures. Unknown
// message text and field values may contain credentials or patient information.
// Only emit the selected fields; never fall back to forwarding a whole line.
func sanitizedLogExcerpt(data []byte) string {
	if len(data) > int(investigationLogMaxBytes) {
		return ""
	}
	trace := excerptTrace{cause: -1}
	inPEM := false
	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte("\n"))
		if bytes.Contains(line, []byte("-----BEGIN ")) {
			inPEM = true
		}
		if inPEM {
			inPEM = !bytes.Contains(line, []byte("-----END "))
			trace.cause, trace.native = -1, false
			continue
		}
		if len(line) > 8192 { // oversized values are ineligible
			trace.cause, trace.native = -1, false
			continue
		}
		trace.add(strings.TrimSpace(string(line)))
	}
	return trace.String()
}

// excerptTrace assembles retained entries in log order within the excerpt budget.
// cause indexes the Java exception that a following native status line may
// still describe: only stack frames may separate the two.
// native is set once a recognized native block header follows that exception;
// only then may blank records sit between the header and its status line.
type excerptTrace struct {
	entries []excerptEntry
	cause   int
	native  bool
}

func (t *excerptTrace) add(line string) {
	text := logText(line)
	switch {
	case javaFrame.MatchString(text):
		return
	case t.cause >= 0 && nativeHeader.MatchString(text):
		t.native = true
		return
	case t.native && blankLogRecord(line):
		return
	}
	if diag, ok := parseNativeDiagnostic(text); ok {
		t.addNative(diag)
		return
	}
	t.native = false
	entry := sanitizedLogEntry(line)
	if entry.String() == "" {
		t.cause = -1
		return
	}
	if n := len(t.entries); n > 0 && t.entries[n-1].String() == entry.String() {
		t.cause = -1
		if entry.cause != "" {
			t.cause = n - 1
		}
		return
	}
	if entry.diag.known() {
		t.clearDiagnostic(entry.diag)
	}
	t.push(entry)
}

// addNative attaches the diagnostic to the immediately preceding exception when
// that association is unambiguous; otherwise it stands alone. A diagnostic
// already shown is never repeated.
func (t *excerptTrace) addNative(diag javaDiagnostic) {
	cause := t.cause
	t.cause, t.native = -1, false
	if cause >= 0 && !t.entries[cause].diag.known() {
		t.clearDiagnostic(diag)
		t.entries[cause].diag = diag
		return
	}
	if t.holds(diag) {
		return
	}
	t.push(excerptEntry{text: diag.fields(), diag: diag})
	t.cause = -1
}

func (t *excerptTrace) holds(diag javaDiagnostic) bool {
	for _, e := range t.entries {
		if e.diag == diag {
			return true
		}
	}
	return false
}

// clearDiagnostic keeps a diagnostic on its latest, most specific holder only.
func (t *excerptTrace) clearDiagnostic(diag javaDiagnostic) {
	for i := range t.entries {
		if t.entries[i].diag == diag {
			t.entries[i].diag = javaDiagnostic{}
			if t.entries[i].cause == "" {
				t.entries = append(t.entries[:i], t.entries[i+1:]...)
				if t.cause > i {
					t.cause--
				}
			}
			return
		}
	}
}

func (t *excerptTrace) push(entry excerptEntry) {
	t.entries = append(t.entries, entry)
	t.cause = -1
	if entry.cause != "" {
		t.cause = len(t.entries) - 1
	}
	for t.size() > maxLogExcerptBytes+1 && len(t.entries) > 0 {
		t.entries = t.entries[1:]
		t.cause--
	}
	if t.cause < 0 {
		t.cause = -1
	}
}

func (t *excerptTrace) size() int {
	size := 0
	for _, e := range t.entries {
		size += len(e.String()) + 1
	}
	return size
}

func (t *excerptTrace) String() string {
	lines := make([]string, len(t.entries))
	for i, e := range t.entries {
		lines[i] = e.String()
	}
	return strings.Join(lines, "\n")
}

// blankLogRecord reports a record with a timestamp and no message.
func blankLogRecord(line string) bool {
	if line == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, line)
	return err == nil
}

// logText removes the Kubernetes timestamp and a leading severity word.
func logText(line string) string {
	if stamp, rest, ok := strings.Cut(line, " "); ok {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			line = strings.TrimSpace(rest)
		}
	}
	for _, level := range []string{"ERROR ", "FATAL ", "WARN "} {
		if strings.HasPrefix(line, level) {
			return strings.TrimPrefix(line, level)
		}
	}
	return line
}

func sanitizedLogEntry(line string) excerptEntry {
	stamp, rest, hasRest := strings.Cut(line, " ")
	if hasRest {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			line = strings.TrimSpace(rest)
		}
	}
	var fields map[string]string
	var ok bool
	if strings.HasPrefix(line, "{") {
		if fields, ok = logsignal.JSONRequestFields(line); !ok {
			return excerptEntry{}
		}
		if len(fields) == 0 {
			// A record without request fields can still carry a Java trace in
			// its message; only the cause relations survive.
			var record map[string]json.RawMessage
			var message string
			if json.Unmarshal([]byte(line), &record) == nil && record["message"] != nil &&
				json.Unmarshal(record["message"], &message) == nil {
				var causes []string
				for _, part := range strings.Split(message, "\n") {
					if cause, ok := sanitizedJavaCause(strings.TrimSpace(part)); ok {
						causes = append(causes, cause.String())
					}
				}
				return excerptEntry{text: strings.Join(causes, "\n")}
			}
		}
	} else {
		for _, level := range []string{"ERROR ", "FATAL ", "WARN "} {
			if strings.HasPrefix(line, level) {
				line = strings.TrimPrefix(line, level)
				break
			}
		}
		if cause, ok := sanitizedJavaCause(line); ok {
			return cause
		}
		if fields, ok = logsignal.LeadingFields(line); !ok {
			return excerptEntry{}
		}
	}
	request, ok := logsignal.NewRequest(fields)
	if !ok {
		return excerptEntry{}
	}
	return excerptEntry{text: request.String()}
}

// Class names and nested-cause relations retain unfamiliar JVM failure types.
// Exception messages and stack frames may contain arbitrary runtime values;
// only the diagnostic fields lifted by parseJavaCause survive.
func sanitizedJavaCause(line string) (excerptEntry, bool) {
	label, operation, diag, ok := parseJavaCause(line)
	if !ok {
		return excerptEntry{}, false
	}
	return excerptEntry{cause: label, operation: operation, diag: diag}, true
}
