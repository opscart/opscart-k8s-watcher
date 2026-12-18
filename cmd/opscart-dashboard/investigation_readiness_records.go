package main

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// Structured record parsing for the readiness classifier. Only top-level
// scalar fields are read, keyed in lower case. A duplicated key, trailing
// data or a broken quote makes the record malformed rather than read by
// whichever value happens to win.

// jsonFields reads one JSON object. Nested objects and arrays are skipped.
func jsonFields(data []byte) (map[string]string, bool) {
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

// logfmtFields reads a record made only of key=value pairs, at least two.
// ok is false for anything else, which is then read as text; malformed is
// true for a pair whose quoted value is broken or a duplicated key.
func logfmtFields(msg []byte) (fields map[string]string, ok, malformed bool) {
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
