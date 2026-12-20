package logsignal

import (
	"bytes"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// MaxObservations bounds the observations one read yields. The newest are
// kept, since the diagnostic rules read the latest failure.
const MaxObservations = 32

// Read describes one bounded log read of one container run that the caller
// already made under its own log access rules.
type Read struct {
	// Target is the investigated subject plus the pod, container and run
	// (current or previous) the read covered. It is copied, never inferred.
	Target investigation.Target
	// Evidence identifies the read. Observation IDs extend it and cite it.
	Evidence    string
	CollectedAt time.Time // when the read completed; zero when unknown
	Truncated   bool      // the read stopped at its byte limit, so its last line may be cut
}

// Reading is what Observe recognized in one read. Counts carry no content.
type Reading struct {
	Observations []investigation.Observation
	Lines        int // lines examined
	Recognized   int // failures recognized, including any beyond MaxObservations
	// Omitted counts records that might be failures but cannot be classified
	// safely, over-long lines, a cut last line and recognized failures beyond
	// MaxObservations. Coverage is partial whenever it is not zero.
	Omitted int
	Undated int // observations whose line had no usable kubelet time
}

// Observe converts the failures one read reports into application request
// observations in line order: each token acquisition rejected with HTTP 401
// that Token accepts, and each other failed request a structured record
// reports (see RequestRecord). An observation states only what its record
// states: the HTTP status, and the operation, dependency, method, sanitized
// route, direction and credential expiry when the record names them. It
// cites the read. Its time is the kubelet line time when the line has one at
// or before CollectedAt, and unknown otherwise. Unknown formats, exception
// traces and free text yield nothing: there is no exception dictionary here.
func Observe(data []byte, r Read) Reading {
	var out Reading
	for len(data) > 0 {
		line, rest, complete := bytes.Cut(data, []byte("\n"))
		data = rest
		if !complete && r.Truncated {
			out.Omitted++ // cut by the read's byte limit
			break
		}
		out.Lines++
		if len(line)+1 > MaxLine {
			out.Omitted++
			continue
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		at, msg, dated := SplitTimestamp(line)
		if !dated {
			msg = line
		}
		o, v := recognize(msg)
		if v == Omitted {
			out.Omitted++
		}
		if v != Signal {
			continue
		}
		out.Recognized++
		o.ID = r.Evidence + "." + strconv.Itoa(out.Recognized)
		o.Support = []string{r.Evidence}
		o.Target, o.CollectedAt = r.Target, r.CollectedAt
		if dated && (r.CollectedAt.IsZero() || !at.After(r.CollectedAt)) {
			o.EvidenceAt = at
		} else {
			out.Undated++
		}
		if len(out.Observations) == MaxObservations {
			copy(out.Observations, out.Observations[1:])
			out.Observations = out.Observations[:MaxObservations-1]
			out.Omitted++
		}
		out.Observations = append(out.Observations, o)
	}
	return out
}

// recognize reads one record without its kubelet timestamp.
func recognize(msg []byte) (investigation.Observation, Verdict) {
	tok, v := Token(msg)
	if v == Omitted {
		return investigation.Observation{}, Omitted
	}
	req, isRequest := RequestRecord(strings.TrimSpace(string(msg)))
	var status int
	var d investigation.Detail
	switch {
	case v == Signal:
		status = tok.Status
		d = investigation.Detail{Operation: TokenOperation, Dependency: tok.Dependency, Expiry: tok.Expiry}
		if isRequest && req.Status == tok.Status {
			d.Method, d.Path, d.Outbound = req.Method, req.Route, req.Direction == "outbound"
			if d.Dependency == "" {
				d.Dependency = req.Dependency
			}
		}
	case !isRequest || (req.Operation == TokenOperation && req.Status == 401):
		// Token rejects a 401 token request this application received rather
		// than made; the request form must not reintroduce it.
		return investigation.Observation{}, Unrelated
	default:
		status = req.Status
		d = investigation.Detail{Operation: req.Operation, Dependency: req.Dependency, Method: req.Method,
			Path: req.Route, Outbound: req.Direction == "outbound", Expiry: req.Expiry}
	}
	return investigation.Observation{Code: investigation.CodeRequestFailed,
		Source: investigation.SourceContainerLog, Strength: investigation.StrengthReported,
		Status: status, Detail: d}, Signal
}
