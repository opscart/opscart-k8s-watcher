package logsignal

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

// Structured records whose field names are not the conventional ones. Which
// field holds the level and which the words is read from the values: a
// level is a level's name in a field of its own, a message is a sentence.
// Only the local analysis reads records this way; an excerpt that may leave
// the cluster keeps to the conventional fields (excerptKeys).

const localDepth = 4 // levels of nesting read of one record

// localFields reads a JSON or key=value record with its nested fields.
func localFields(line string) (map[string]string, bool) {
	if !strings.HasPrefix(line, "{") {
		fields, ok, _ := LogfmtFields([]byte(line))
		return fields, ok
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(line)))
	dec.UseNumber()
	var record map[string]any
	if dec.Decode(&record) != nil || dec.More() {
		return nil, false
	}
	out := map[string]string{}
	flatten(out, "", record, localDepth)
	return out, true
}

// levelNames are the names, and single letters, of levels.
var levelNames = map[string]severity{"e": severityError, "f": severityError, "c": severityError, "err": severityError,
	"error": severityError, "fatal": severityError, "critical": severityError, "crit": severityError, "severe": severityError,
	"panic": severityError, "emerg": severityError, "alert": severityError, "w": severityWarning, "warn": severityWarning,
	"warning": severityWarning, "i": severityInformational, "info": severityInformational, "information": severityInformational,
	"notice": severityInformational, "debug": severityInformational, "trace": severityInformational, "d": severityInformational,
	"verbose": severityInformational}

// shapeLevel is the level a record declares in a field of any name. A single
// letter counts only in a field named like one for levels.
func shapeLevel(fields map[string]string) severity {
	for _, k := range sortedKeys(fields) {
		name := strings.TrimLeft(lastSegment(k), "@_")
		level, ok := levelNames[strings.ToLower(fields[k])]
		if ok && len(name) <= 10 && (len(fields[k]) > 1 || strings.HasPrefix(name, "l") || strings.HasPrefix(name, "s")) {
			return level
		}
	}
	return severityUnknown
}

var (
	messageNames = []string{"message", "msg", "m", "@m", "@mt", "txt", "text", "event", "evt", "summary", "title", "action", "status_text"}
	// reasonNames hold an explanation beside a message.
	reasonNames = []string{"err", "error", "reason", "why", "because", "cause", "detail", "details", "description", "problem", "explanation",
		"note", "remark", "@x", "exception", "context"}
)

// recordWords are the message of a record and what else it says in words.
// Fields named like credentials, times and identifiers are left out.
func recordWords(fields map[string]string) (message, reason string) {
	keys := sortedKeys(fields)
	pick := func(names []string, accept func(string) bool) string {
		for _, n := range names {
			for _, k := range keys {
				if lastSegment(k) == n && !credentialField.MatchString(k+"=") && accept(fields[k]) {
					return k
				}
			}
		}
		return ""
	}
	label := func(v string) bool {
		return strings.ContainsFunc(v, unicode.IsLetter) && levelNames[strings.ToLower(v)] == 0
	}
	used := pick(messageNames, sentenceLike)
	if used == "" {
		used = pick(messageNames, label)
	}
	message = strings.TrimSpace(fields[used])
	var rest []string
	add := func(k string) {
		if v := strings.TrimSpace(fields[k]); k != "" && k != used && !strings.Contains(message, v) && !slices.Contains(rest, v) && len(rest) < 2 {
			rest = append(rest, v)
		}
	}
	add(pick(reasonNames, sentenceLike))
	for _, k := range keys {
		if sentenceLike(fields[k]) && !credentialField.MatchString(k+"=") {
			add(k)
		}
	}
	if message == "" && len(rest) > 0 {
		message, rest = rest[0], rest[1:]
	}
	return message, strings.Join(rest, "; ")
}

// causeLabel is a named cause nested in a structured error, such as the type
// of its "reason" object, that the error's own text leaves out.
func causeLabel(fields map[string]string, text string) string {
	for _, k := range sortedKeys(fields) {
		parts := strings.Split(k, ".")
		if len(parts) < 2 || !slices.Contains([]string{"reason", "cause"}, parts[len(parts)-2]) ||
			!slices.Contains([]string{"type", "name", "code"}, parts[len(parts)-1]) {
			continue
		}
		if v := fields[k]; errorLabel(v) != "" && !strings.Contains(text, v) {
			return v
		}
	}
	return ""
}

// sentenceLike reports a value of several words.
func sentenceLike(v string) bool {
	words := 0
	for _, w := range strings.Fields(v) {
		if strings.ContainsFunc(w, unicode.IsLetter) {
			words++
		}
	}
	return words >= 2 && !strings.HasPrefix(v, "{") && !strings.HasPrefix(v, "[")
}

func lastSegment(key string) string { return key[strings.LastIndexByte(key, '.')+1:] }

func sortedKeys(fields map[string]string) []string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
