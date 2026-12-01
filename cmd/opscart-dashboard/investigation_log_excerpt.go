package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxLogExcerptBytes = 384

var (
	excerptLabel  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)
	apiVersion    = regexp.MustCompile(`^v[0-9]{1,3}$`)
	javaFailure   = regexp.MustCompile(`^(Caused by: |Suppressed: )?(?:[a-zA-Z_$][[:word:]$]*\.)*([A-Z][a-zA-Z0-9$]{0,70}(?:Exception|Error|Failure))(?::|$)`)
	identityError = regexp.MustCompile(`^invalid_client: (?:simulated )?client secret (has )?expired[.!]?$`)
)

// sanitizedLogExcerpt retains evidence from recognized log structures. Unknown
// message text and field values may contain credentials or patient information.
// Only emit the selected fields; never fall back to forwarding a whole line.
func sanitizedLogExcerpt(data []byte) string {
	if len(data) > int(investigationLogMaxBytes) {
		return ""
	}
	var selected []string
	size := 0
	inPEM := false
	for len(data) > 0 {
		var line []byte
		line, data, _ = bytes.Cut(data, []byte("\n"))
		if bytes.Contains(line, []byte("-----BEGIN ")) {
			inPEM = true
		}
		if inPEM {
			inPEM = !bytes.Contains(line, []byte("-----END "))
			continue
		}
		if len(line) > 8192 { // oversized values are ineligible
			continue
		}
		entry := sanitizedLogLine(strings.TrimSpace(string(line)))
		if entry == "" || (len(selected) > 0 && selected[len(selected)-1] == entry) {
			continue
		}
		selected = append(selected, entry)
		size += len(entry) + 1
		for size > maxLogExcerptBytes+1 && len(selected) > 0 {
			size -= len(selected[0]) + 1
			selected = selected[1:]
		}
	}
	return strings.Join(selected, "\n")
}

func sanitizedLogLine(line string) string {
	stamp, rest, hasRest := strings.Cut(line, " ")
	if hasRest {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			line = strings.TrimSpace(rest)
		}
	}
	var fields map[string]string
	if strings.HasPrefix(line, "{") {
		var record map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &record) != nil {
			return ""
		}
		fields = make(map[string]string)
		for _, key := range []string{"operation", "direction", "dependency", "method", "route", "status", "detail"} {
			var value string
			if raw := record[key]; raw != nil {
				if json.Unmarshal(raw, &value) == nil {
					fields[key] = value
				} else if key == "status" {
					fields[key] = string(raw)
				}
			}
		}
		if raw := record["message"]; raw != nil && len(fields) == 0 {
			var message string
			if json.Unmarshal(raw, &message) == nil {
				var causes []string
				for _, part := range strings.Split(message, "\n") {
					if cause := sanitizedJavaCause(strings.TrimSpace(part)); cause != "" {
						causes = append(causes, cause)
					}
				}
				return strings.Join(causes, "\n")
			}
		}
	} else {
		for _, level := range []string{"ERROR ", "FATAL ", "WARN "} {
			if strings.HasPrefix(line, level) {
				line = strings.TrimPrefix(line, level)
				break
			}
		}
		if cause := sanitizedJavaCause(line); cause != "" {
			return cause
		}
		fields = make(map[string]string)
		// Consume only a leading sequence of key=value fields. Never extract
		// apparent fields from a quoted message or arbitrary trailing prose.
		for line != "" {
			key, remaining, ok := strings.Cut(line, "=")
			if !ok || !excerptLabel.MatchString(key) {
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
				return ""
			}
			fields[key] = value
		}
	}

	status, err := strconv.Atoi(fields["status"])
	if err != nil || len(fields["status"]) != 3 || status < 400 || status > 599 {
		return ""
	}
	var result []string
	if v := fields["operation"]; safeLogLabel(v) {
		result = append(result, "operation="+v)
	}
	if v := fields["direction"]; v == "outbound" || v == "inbound" {
		result = append(result, "direction="+v)
	}
	if v := fields["dependency"]; safeLogLabel(v) {
		result = append(result, "dependency="+v)
	}
	switch method := fields["method"]; method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		result = append(result, "method="+method)
	}
	if route := sanitizedRoute(fields["route"]); route != "" {
		result = append(result, "route="+route)
	}
	result = append(result, "status="+fields["status"])
	if identityError.MatchString(fields["detail"]) {
		result = append(result, "detail=invalid_client: client secret expired")
	}
	return strings.Join(result, " ")
}

// Class names and nested-cause relations retain unfamiliar JVM failure types.
// Exception messages and stack frames may contain arbitrary runtime values.
func sanitizedJavaCause(line string) string {
	if strings.HasPrefix(line, `Exception in thread "`) {
		_, rest, ok := strings.Cut(strings.TrimPrefix(line, `Exception in thread "`), `" `)
		if !ok {
			return ""
		}
		line = rest
	}
	m := javaFailure.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

func safeLogLabel(s string) bool {
	if !excerptLabel.MatchString(s) {
		return false
	}
	// Standard credential formats can also conform to the service-label grammar.
	for _, prefix := range []string{"sk-", "sk_", "ghp_", "gho_", "github_pat_", "xox", "eyj", "akia", "asia"} {
		if strings.HasPrefix(s, prefix) {
			return false
		}
	}
	return true
}

// Retain the API version and resource collection. Subsequent segments may
// be record IDs, names or other user data. Queries/fragments are never sent.
func sanitizedRoute(raw string) string {
	path, _, _ := strings.Cut(raw, "?")
	path, _, _ = strings.Cut(path, "#")
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	result := ""
	if apiVersion.MatchString(parts[0]) {
		result = "/" + parts[0]
		parts = parts[1:]
	}
	if len(parts) > 0 && parts[0] != "" {
		if !safeLogLabel(parts[0]) {
			return ""
		}
		result += "/" + parts[0]
		if len(parts) > 1 {
			result += "/[redacted]"
		}
	}
	if result == "" {
		return "/"
	}
	return result
}
