package logsignal

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The kubelet's own probe requests in a container's log. An endpoint that
// does not exist makes the application log a missing resource, which says
// something about the probe's configuration and nothing about a failure of
// the application. Such records become one investigation.CodeProbeRequestLogged
// observation. Only the configured path is ever reported.

// Probe is one HTTP probe of the container a read covers, as the pod
// specification configures it.
type Probe struct {
	Kind string // investigation.ProbeLiveness and so on
	Path string // without query
	Port string // number, empty when it cannot be resolved
	Host string // configured Host header or host, empty for the pod's own address
	// CustomAgent: the probe's headers set a User-Agent, so its requests do
	// not carry the kubelet's own.
	CustomAgent bool
}

// probeRecord counts the records of one response to one probed path.
type probeRecord struct {
	probe  Probe
	status int
	count  int
	first  logLine
}

type probeRecords []probeRecord

var (
	quotedSegment = regexp.MustCompile(`"[^"]*"`)
	// requestContext are the fields a web server appends to an error about a request.
	requestContext = regexp.MustCompile(`,\s*(?:client|server|host|request|referrer):\s*(?:"[^"]*"|[^,]*)`)
	requestNoise   = regexp.MustCompile(`HTTP/\d(?:\.\d)?|kube-probe/[\d.]+|(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?`)
	letters        = regexp.MustCompile(`[A-Za-z]+`)
	// responseWord may stand beside a request and its status without adding
	// anything; rejectedWord, beside one the application did not serve.
	responseWord = wordSet("request response http status code returned responded with get head for the to")
	rejectedWord = wordSet(`request response http status code returned responded with get head for the to
		open failed no such file or directory not found page resource static url uri path route endpoint a an is was
		does exist cannot error handler mapping matching matched unknown access denied forbidden unauthorized by rule on at index of`)
)

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(list) {
		out[w] = true
	}
	return out
}

// take counts text when it is a rejected request to a probed path and
// reports nothing else, and says whether it did.
func (rs *probeRecords) take(r Read, text string, l logLine) bool {
	if len(r.Probes) == 0 {
		return false
	}
	req, isRequest := readRequest(text)
	if req.status > 0 && req.status < 400 {
		return false
	}
	taken := false
	for _, p := range r.Probes {
		if !p.requested(req, isRequest, text, r.PodIP) || !onlyRejects(text, p.Path, req.status) {
			continue
		}
		taken = true
		rs.count(p, req.status, l)
	}
	return taken
}

// requested reports that a record is about the probe's request. A record that
// shows another method than the kubelet's GET, or another client's agent, is
// not. Otherwise the path alone identifies it, except the root, which any
// client requests: there the record must name the kubelet, by its agent or by
// the address it probes.
func (p Probe) requested(req loggedRequest, isRequest bool, text, podIP string) bool {
	if m := shownMethod(text); m != "" && m != "GET" {
		return false
	}
	if a := shownAgent(text); a != "" && !p.CustomAgent && !strings.HasPrefix(a, kubeletAgent) {
		return false
	}
	toPod := podIP != "" && req.host == podIP
	if toPod && req.port != "" && p.Port != "" && req.port != p.Port {
		return false
	}
	if p.Path == "/" {
		return isRequest && req.path == "/" && (toPod || strings.Contains(text, kubeletAgent) || p.Host != "" && req.host == p.Host)
	}
	if isRequest {
		return req.path == p.Path
	}
	for word := range strings.FieldsSeq(text) {
		if strings.Trim(word, `"'(),;:.`) == p.Path {
			return true
		}
	}
	return false
}

// onlyRejects reports a record that says nothing beyond the request to path
// being rejected. A server error, or any word that does not belong to a
// rejection, may report a failure behind the endpoint and stays one.
func onlyRejects(text, path string, status int) bool {
	rest := text
	if accessRecord.MatchString(rest) {
		return true // an access log states requests and responses only
	}
	rest = requestContext.ReplaceAllString(recordBody(rest), " ")
	rest = quotedSegment.ReplaceAllStringFunc(rest, func(q string) string {
		if strings.Contains(q, path) {
			return " "
		}
		return q
	})
	rest = requestNoise.ReplaceAllString(rest, " ")
	if path != "/" {
		rest = strings.ReplaceAll(rest, path, " ")
	}
	allowed := rejectedWord
	if status >= 500 {
		allowed = responseWord
	}
	for _, w := range letters.FindAllString(rest, -1) {
		if !allowed[strings.ToLower(w)] {
			return false
		}
	}
	return true
}

// accessRecord is a line of the common or combined access log format.
var accessRecord = regexp.MustCompile(`^\S+ \S+ \S+ \[[^\]]+\] "[A-Z]+ [^"]*" \d{3} `)

func (rs *probeRecords) count(p Probe, status int, l logLine) {
	for i := range *rs {
		if x := &(*rs)[i]; x.probe == p && x.status == status {
			x.count++
			return
		}
	}
	*rs = append(*rs, probeRecord{probe: p, status: status, count: 1, first: l})
}

// observations are the records as observations of r. A server often logs one
// rejection twice, as an error without a status and as an access record; only
// the one with the status is counted.
func (rs probeRecords) observations(r Read) []investigation.Observation {
	var out []investigation.Observation
	for _, x := range rs {
		if x.status == 0 && rs.answered(x.probe) {
			continue
		}
		o := investigation.Observation{ID: r.Evidence + ".probe" + strconv.Itoa(len(out)+1), Code: investigation.CodeProbeRequestLogged,
			Source: investigation.SourceContainerLog, Strength: investigation.StrengthReported, Support: []string{r.Evidence},
			Target: r.Target, CollectedAt: r.CollectedAt, Status: x.status,
			Detail: investigation.Detail{Path: x.probe.Path, Count: x.count, Probe: investigation.ProbeDetail{Kind: x.probe.Kind}}}
		if x.first.dated && (r.CollectedAt.IsZero() || !x.first.at.After(r.CollectedAt)) {
			o.EvidenceAt = x.first.at
		}
		if out = append(out, o); len(out) == maxProbeObservations {
			break
		}
	}
	return out
}

const maxProbeObservations = 6

func (rs probeRecords) answered(p Probe) bool {
	for _, x := range rs {
		if x.probe == p && x.status != 0 {
			return true
		}
	}
	return false
}
