package logsignal

import (
	"regexp"
	"strconv"
	"strings"
)

// loggedRequest is one HTTP request a record reports, as access logs, web
// frameworks and structured loggers write it. It is used only to compare
// paths and statuses inside this package: no part of it is released.
type loggedRequest struct {
	path   string // without query
	host   string // as an absolute URL or a host field states it
	port   string
	status int // zero when the record states none
}

const maxRequestLine = 2048 // bytes of a record examined for a request

var (
	requestLine = regexp.MustCompile(`\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+"?(?:https?://([^\s"/:]+)(?::(\d+))?)?(/[^\s"?#]*)(?:[?#][^\s"]*)?`)
	// requestStatus follows a request line: `HTTP/1.1" 404`, "- 200 -", "returned 503".
	requestStatus = regexp.MustCompile(`^"?(?:\s+HTTP/\d(?:\.\d)?)?"?[\s:=>|,-]*(?:(?:(?i:returned|responded|status(?:[_ ]?code)?|with|http|code))[\s:=]*)*(\d{3})\b(\s?(?:ms|s|us|µs|bytes|B)\b)?`)
	requestMethod = regexp.MustCompile(`\b(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b`)
	pathField     = regexp.MustCompile(`\b(?:url|uri|path|route|target|request_uri)"?\s*[:=]\s*"?(?:https?://([^\s"/:]+)(?::(\d+))?)?(/[^\s"?#,}]*)`)
	statusField   = regexp.MustCompile(`(?i)\bstatus(?:[_ ]?code)?"?\s*[:=]\s*"?(\d{3})\b`)
	// protocolMethod is the method of a full request line, whatever it is called.
	protocolMethod = regexp.MustCompile(`\b([A-Z]+) \S+ HTTP/\d`)
	methodField    = regexp.MustCompile(`(?i)\bmethod"?\s*[:=]\s*"?([a-z]+)`)
	agentField     = regexp.MustCompile(`(?i)user[_-]?agent"?\s*[:=]\s*\[?(?:"([^"]*)"|([^\s",}\]]+))`)
	productToken   = regexp.MustCompile(`^[A-Za-z][\w.+-]*/\d`)
	hostField      = regexp.MustCompile(`\bhost"?\s*[:=]\s*"?([^\s",:]+)(?::(\d+))?`)
)

// readRequest reads the request a record reports, and its response status
// when the record states one.
func readRequest(text string) (loggedRequest, bool) {
	text = text[:min(len(text), maxRequestLine)]
	if !containsAny(text, "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS") {
		return loggedRequest{}, false
	}
	var r loggedRequest
	if m := requestLine.FindStringSubmatchIndex(text); m != nil {
		r.host, r.port, r.path = group(text, m, 1), group(text, m, 2), group(text, m, 3)
		if s := requestStatus.FindStringSubmatch(text[m[1]:]); s != nil && s[2] == "" {
			r.status, _ = strconv.Atoi(s[1])
		}
	} else if m := pathField.FindStringSubmatchIndex(text); m != nil && requestMethod.MatchString(text) {
		r.host, r.port, r.path = group(text, m, 1), group(text, m, 2), group(text, m, 3)
	} else {
		return loggedRequest{}, false
	}
	if m := statusField.FindStringSubmatch(text); m != nil && r.status == 0 {
		r.status, _ = strconv.Atoi(m[1])
	}
	if r.status < 100 || r.status > 599 {
		r.status = 0
	}
	if m := hostField.FindStringSubmatch(text); m != nil && r.host == "" {
		r.host, r.port = m[1], m[2]
	}
	return r, true
}

// kubeletAgent begins the User-Agent of the kubelet's own probe requests.
const kubeletAgent = "kube-probe/"

// shownMethod is the request method text shows, empty when it shows none.
func shownMethod(text string) string {
	text = text[:min(len(text), maxRequestLine)]
	for _, re := range []*regexp.Regexp{protocolMethod, methodField} {
		if m := re.FindStringSubmatch(text); m != nil {
			return strings.ToUpper(m[1])
		}
	}
	return requestMethod.FindString(text)
}

// shownAgent is the User-Agent text shows, in a field that names it or after
// the status of an access record, empty when it shows none.
func shownAgent(text string) string {
	text = text[:min(len(text), maxRequestLine)]
	agent := ""
	if m := agentField.FindStringSubmatch(text); m != nil {
		agent = m[1] + m[2] // one of them matched
	} else if at := accessRecord.FindStringIndex(text); at != nil {
		agent = accessAgent(quotedSegment.FindAllString(text[at[1]:], -1))
	}
	if agent == "-" {
		return ""
	}
	return agent
}

// accessAgent picks the agent among the quoted fields that follow an access
// record's status: the kubelet's wherever a custom format puts it, else the
// second, after the referrer, else a lone field that names a product.
func accessAgent(fields []string) string {
	for i, f := range fields {
		fields[i] = strings.Trim(f, `"`)
		if strings.HasPrefix(fields[i], kubeletAgent) {
			return fields[i]
		}
	}
	switch {
	case len(fields) > 1:
		return fields[1]
	case len(fields) == 1 && productToken.MatchString(fields[0]):
		return fields[0]
	}
	return ""
}

func group(s string, m []int, i int) string {
	if m[2*i] < 0 {
		return ""
	}
	return s[m[2*i]:m[2*i+1]]
}

// served reports a request the application answered successfully as part of
// its work: neither a probe nor a metrics scrape, which go on while nothing
// else works.
func (r Read) served(req loggedRequest) bool {
	if req.status < 200 || req.status > 399 || r.MetricsPath != "" && req.path == r.MetricsPath {
		return false
	}
	for _, p := range r.Probes {
		if req.path == p.Path {
			return false
		}
	}
	return true
}
