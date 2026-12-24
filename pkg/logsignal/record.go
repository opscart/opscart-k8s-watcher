package logsignal

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Structured record parsing shared by every recognizer. Only top-level scalar
// fields are read. A duplicated key, trailing data or a broken quote makes a
// record malformed rather than read by whichever value happens to win.

// fieldLabel is the grammar of a leading field key and of a safe label value.
var fieldLabel = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)

// SplitTimestamp separates the kubelet's RFC 3339 timestamp, which starts
// every line of a read requested with timestamps, from the record. It is the
// only line time used: never the application's own time field.
func SplitTimestamp(line []byte) (time.Time, []byte, bool) {
	cut := bytes.IndexByte(line, ' ')
	if cut <= 0 || cut > len("2006-01-02T15:04:05.999999999-07:00") {
		return time.Time{}, nil, false
	}
	at, err := time.Parse(time.RFC3339Nano, string(line[:cut]))
	if err != nil {
		return time.Time{}, nil, false
	}
	return at.UTC(), line[cut+1:], true
}

// JSONFields reads one JSON object, keyed in lower case. Nested objects and
// arrays are skipped.
func JSONFields(data []byte) (map[string]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	fields := map[string]string{}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return nil, false
		}
		key = strings.ToLower(key)
		if seen[key] {
			return nil, false
		}
		seen[key] = true
		if t, err = dec.Token(); err != nil {
			return nil, false
		}
		switch v := t.(type) {
		case json.Delim:
			if skipNested(dec) != nil {
				return nil, false
			}
		case string:
			fields[key] = v
		case json.Number:
			fields[key] = v.String()
		case bool:
			fields[key] = strconv.FormatBool(v)
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}

func skipNested(dec *json.Decoder) error {
	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// LogfmtFields reads a record made only of key=value pairs, at least two,
// keyed in lower case. ok is false for anything else, which is then read as
// text; malformed is true for a pair whose quoted value is broken or a
// duplicated key.
func LogfmtFields(msg []byte) (fields map[string]string, ok, malformed bool) {
	s := string(msg)
	fields = map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i == len(s) {
			break
		}
		start := i
		for i < len(s) && logfmtKeyByte(s[i]) {
			i++
		}
		if i == start || i == len(s) || s[i] != '=' {
			return nil, false, false
		}
		key := strings.ToLower(s[start:i])
		i++
		var value string
		if i < len(s) && s[i] == '"' {
			n := quotedLen(s[i:])
			v, err := strconv.Unquote(s[i : i+n])
			if n == 0 || err != nil || (i+n < len(s) && s[i+n] != ' ') {
				return nil, false, true
			}
			value, i = v, i+n
		} else {
			start = i
			for i < len(s) && s[i] != ' ' {
				i++
			}
			value = s[start:i]
		}
		if _, dup := fields[key]; dup {
			return nil, false, true
		}
		fields[key] = value
	}
	if len(fields) < 2 {
		return nil, false, false
	}
	return fields, true, false
}

func logfmtKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '.' || c == '-'
}

// quotedLen is the length of the double-quoted value at the start of s,
// quotes included, or 0 when it is not terminated.
func quotedLen(s string) int {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return 0
}

// LeadingFields reads only a leading sequence of key=value fields, never
// apparent fields inside a quoted message or arbitrary trailing prose. A
// detail field takes the rest of the line. ok is false for a duplicated key.
func LeadingFields(line string) (map[string]string, bool) {
	fields := make(map[string]string)
	for line != "" {
		key, remaining, ok := strings.Cut(line, "=")
		if !ok || !fieldLabel.MatchString(key) {
			break
		}
		if key == "detail" {
			fields[key] = remaining
			break
		}
		if strings.HasPrefix(remaining, "\"") || strings.HasPrefix(remaining, "'") {
			break
		}
		var value string
		value, line, _ = strings.Cut(remaining, " ")
		line = strings.TrimLeft(line, " ")
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		fields[key] = value
	}
	return fields, true
}
