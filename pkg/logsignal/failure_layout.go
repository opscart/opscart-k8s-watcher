package logsignal

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// Exceptions whose type, message, frames and causes a logger spreads over
// the fields of a record or runs together on one line. They are rewritten to
// the layout their runtime prints, which the exception readers know. As with
// failure_header.go this is for recognition only: the excerpt that may leave
// the cluster reads a record as it stands.

// maxCauses bounds the causes read from one line or object.
const maxCauses = 16

const (
	inlineCause = " ---> "
	endOfCause  = "   --- End of inner exception stack trace ---"
)

// inlineCauses puts each cause that .NET printed on the line of the exception
// it caused on a line of its own. An arrow counts only between two exceptions.
func inlineCauses(lines []string) []string {
	if !slices.ContainsFunc(lines, func(l string) bool { return causeStart(l) >= 0 }) {
		return lines
	}
	var out []string
	for _, line := range lines {
		for range maxCauses {
			at := causeStart(line)
			if at < 0 {
				break
			}
			out = append(out, line[:at])
			line = line[at:]
		}
		out = append(out, line)
	}
	return out
}

// causeStart is where the first cause on a line starts, after the exception
// it caused, or -1.
func causeStart(line string) int {
	for from := 0; ; {
		i := strings.Index(line[from:], inlineCause)
		if i < 0 {
			return -1
		}
		at := from + i
		from = at + len(inlineCause)
		cause := innerIndex.ReplaceAllString(line[from:], "")
		if !throwableHead.MatchString(cause) && !typeHead.MatchString(cause) {
			continue
		}
		caused := strings.TrimPrefix(strings.TrimSpace(line[:at]), strings.TrimSpace(inlineCause)+" ")
		if _, inline := inlineThrowable(caused); inline || throwableHead.MatchString(caused) || typeHead.MatchString(caused) {
			return at
		}
	}
}

// headedStack is a stack that holds only frames, under the exception that
// other fields of its record name.
func headedStack(typ, message string, stack []string) ([]string, bool) {
	first := ""
	for _, l := range stack {
		if first = strings.TrimSpace(l); first != "" {
			break
		}
	}
	if !frameStart.MatchString(first) {
		return nil, false
	}
	head := message
	if len(splitHeads(message)) == 0 {
		if typ == "" {
			return nil, false
		}
		head = strings.TrimSpace(typ + ": " + message)
	}
	return append(strings.Split(head, "\n"), stack...), true
}

// labelledCode is the error code that a client printed on a line of its own
// between an exception's message and its frames.
func labelledCode(report []string) string {
	var details []string
	for i, raw := range report {
		t := strings.TrimSpace(raw)
		if frameStart.MatchString(t) {
			break
		}
		if i > 0 && t != "" && detailOf(raw, t) {
			details = append(details, t)
		}
	}
	return detailedCode(details)
}

// causeObject is one exception a serializer wrote as an object.
type causeObject struct{ typ, message, stack string }

var (
	exceptionObjects = []string{"exception", "error", "err", "ex"}
	innerObjects     = []string{"innerexception", "inner_exception"}
	objectTypes      = []string{"type", "classname", "class", "name"}
	objectStacks     = []string{"stacktrace", "stacktracestring", "stack_trace", "stack"}
)

// nestedCauses prints the exception object of a JSON record that holds its
// cause as an object of its own.
func nestedCauses(line string) ([]string, bool) {
	if lower := strings.ToLower(line); !containsAny(lower, innerObjects...) {
		return nil, false
	}
	var record map[string]any
	if json.Unmarshal([]byte(line), &record) != nil {
		return nil, false
	}
	at := lowerKeys(record)
	for _, k := range exceptionObjects {
		if nested, ok := at[k].(map[string]any); ok {
			at = lowerKeys(nested)
			break
		}
	}
	var chain []causeObject
	for range maxCauses {
		text := func(keys []string) string {
			for _, k := range keys {
				if s, ok := at[k].(string); ok && strings.TrimSpace(s) != "" {
					return maskMessage(s)
				}
			}
			return ""
		}
		c := causeObject{typ: text(objectTypes), message: text([]string{"message"}), stack: text(objectStacks)}
		if safeType(c.typ) == "" {
			break
		}
		chain = append(chain, c)
		var inner map[string]any
		for _, k := range innerObjects {
			if nested, ok := at[k].(map[string]any); ok {
				inner = nested
				break
			}
		}
		if inner == nil {
			break
		}
		at = lowerKeys(inner)
	}
	if len(chain) < 2 {
		return nil, false
	}
	return printedCauses(chain), true
}

func lowerKeys(object map[string]any) map[string]any {
	out := make(map[string]any, len(object))
	for _, k := range slices.Sorted(maps.Keys(object)) { // of names that differ in case only, always the same one
		out[strings.ToLower(k)] = object[k]
	}
	return out
}

// printedCauses is a chain as .NET prints it: each cause above the frames of
// the exception it caused.
func printedCauses(chain []causeObject) []string {
	var out []string
	for i, c := range chain {
		lead := ""
		if i > 0 {
			lead = inlineCause
		}
		out = append(out, strings.Split(lead+c.typ+": "+c.message, "\n")...)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].stack != "" {
			out = append(out, strings.Split(chain[i].stack, "\n")...)
		}
		if i > 0 {
			out = append(out, endOfCause)
		}
	}
	return out
}
