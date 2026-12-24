package logsignal

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Request is one failed HTTP request a structured record reports: status 400
// to 599 and only the fields that pass their allowlist. Every string is a
// safe label, an allowlisted method or direction, or a sanitized route.
type Request struct {
	Operation  string
	Direction  string // "outbound", "inbound" or unknown
	Dependency string
	Method     string
	Route      string // see Route
	Status     int
	Expiry     investigation.Expiry // from the detail field only, see SecretExpiry
}

// requestKeys are the JSON keys a request record is read from.
var requestKeys = []string{"operation", "direction", "dependency", "method", "route", "status", "detail"}

// JSONRequestFields reads the request keys of one JSON record. A status that
// is not a JSON string keeps its literal form. ok is false for malformed
// JSON.
func JSONRequestFields(line string) (map[string]string, bool) {
	var record map[string]json.RawMessage
	if json.Unmarshal([]byte(line), &record) != nil {
		return nil, false
	}
	fields := make(map[string]string)
	for _, key := range requestKeys {
		var value string
		if raw := record[key]; raw != nil {
			if json.Unmarshal(raw, &value) == nil {
				fields[key] = value
			} else if key == "status" {
				fields[key] = string(raw)
			}
		}
	}
	return fields, true
}

// RequestRecord recognizes msg, one record without its kubelet timestamp, as
// a JSON object or a leading sequence of key=value fields after an optional
// ERROR, FATAL or WARN word.
func RequestRecord(msg string) (Request, bool) {
	var fields map[string]string
	var ok bool
	if strings.HasPrefix(msg, "{") {
		fields, ok = JSONRequestFields(msg)
	} else {
		for _, level := range []string{"ERROR ", "FATAL ", "WARN "} {
			if strings.HasPrefix(msg, level) {
				msg = strings.TrimPrefix(msg, level)
				break
			}
		}
		fields, ok = LeadingFields(msg)
	}
	if !ok {
		return Request{}, false
	}
	return NewRequest(fields)
}

// NewRequest keeps the allowlisted values of a request record's fields. ok
// is false unless status is a three-digit HTTP status from 400 to 599.
func NewRequest(fields map[string]string) (Request, bool) {
	status, err := strconv.Atoi(fields["status"])
	if err != nil || len(fields["status"]) != 3 || status < 400 || status > 599 {
		return Request{}, false
	}
	r := Request{Status: status, Route: Route(fields["route"]), Expiry: SecretExpiry(fields["detail"])}
	if v := fields["operation"]; safeName(v) {
		r.Operation = v
	}
	if v := fields["direction"]; v == "outbound" || v == "inbound" {
		r.Direction = v
	}
	if v := fields["dependency"]; safeName(v) {
		r.Dependency = v
	}
	switch method := fields["method"]; method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
		r.Method = method
	}
	return r, true
}

// String is the request's sanitized key=value form. A recognized expiry is
// written as SecretExpiredDetail, a simulated one as SimulatedExpiryDetail.
func (r Request) String() string {
	var result []string
	if r.Operation != "" {
		result = append(result, "operation="+r.Operation)
	}
	if r.Direction != "" {
		result = append(result, "direction="+r.Direction)
	}
	if r.Dependency != "" {
		result = append(result, "dependency="+r.Dependency)
	}
	if r.Method != "" {
		result = append(result, "method="+r.Method)
	}
	if r.Route != "" {
		result = append(result, "route="+r.Route)
	}
	result = append(result, "status="+strconv.Itoa(r.Status))
	switch r.Expiry {
	case investigation.ExpiryReported:
		result = append(result, SecretExpiredDetail)
	case investigation.ExpirySimulated:
		result = append(result, SimulatedExpiryDetail)
	}
	return strings.Join(result, " ")
}

// SafeLabel reports a service-style label that is not a standard credential
// format, which can also conform to the label grammar.
func SafeLabel(s string) bool {
	if !fieldLabel.MatchString(s) {
		return false
	}
	for _, prefix := range []string{"sk-", "sk_", "ghp_", "gho_", "github_pat_", "xox", "eyj", "akia", "asia"} {
		if strings.HasPrefix(s, prefix) {
			return false
		}
	}
	return true
}

// copyName is a name in words with the hash of one copy or release.
var copyName = regexp.MustCompile(`^[a-z]{3,}(?:-[a-z]{2,}){0,4}-[0-9a-f]{4,10}$`)

// safeName is a safe label that does not look like a generated secret.
func safeName(s string) bool { return SafeLabel(s) && (!generated(s) || copyName.MatchString(s)) }

var apiVersion = regexp.MustCompile(`^v[0-9]{1,3}$`)

// Route retains the API version and resource collection of a request path.
// Subsequent segments may be record IDs, names or other user data, and
// queries and fragments are never kept. It is empty for anything that is not
// an absolute path.
func Route(raw string) string {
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
		if !safeName(parts[0]) {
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
