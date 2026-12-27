package logsignal

import (
	"bytes"
	"context"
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
	Ending      Ending    // how the run stands or ended, as Kubernetes reports it
	Truncated   bool      // the read stopped at its byte limit, so its last line may be cut
	// Probes, PodIP and MetricsPath say which requests in the log are not the
	// application's work: the container's HTTP probes, the address the kubelet
	// sends them to, and the path metrics are scraped from. Unknown is empty.
	Probes      []Probe
	PodIP       string
	MetricsPath string
	// Identities relates the segments of one investigation; nil relates
	// nothing outside this read.
	Identities *Identities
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
	// Output is the run's last output, sanitized and uninterpreted, when it
	// did not stay healthy and no failure was read in it. It is evidence to
	// show beside a diagnosis, never a finding.
	Output  investigation.ReportedReason `json:"-"`
	Undated int                          // observations whose line had no usable kubelet time
	// Evidence is what was kept beyond Observations.
	Evidence *Evidence `json:"-"`
}

// Observe converts the failures one read reports into observations in line
// order. A request observation is each token acquisition rejected with HTTP
// 401 that Token accepts, and each other failed request a structured record
// reports (see RequestRecord): it states only what its record states, the
// HTTP status, and the operation, dependency, method, sanitized route,
// direction and credential expiry when the record names them. An
// application failure observation (investigation.CodeApplicationFailure) is
// each distinct exception, traceback, panic or failure-stating error record
// the read's structure reveals (see extractFailures), whether or not its
// type has been seen before; a recognized request record is never also read
// as a failure, and neither is a rejected request to one of r.Probes
// (probe_request.go). Each observation cites the read. Its time is the kubelet line
// time of its first line when that is at or before CollectedAt, and unknown
// otherwise.
func Observe(data []byte, r Read) Reading {
	out, _ := ObserveContext(context.Background(), data, r)
	return out
}

// ObserveContext is Observe until ctx is done. It then returns the context's
// error and nothing of what was read: a part of a read supports no
// conclusion. ctx is checked before every record and every report.
func ObserveContext(ctx context.Context, data []byte, r Read) (Reading, error) {
	var out Reading
	var lines []logLine
	if r.Identities == nil {
		r.Identities = NewIdentities()
	}
	requests := newRequestGroups()
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return Reading{}, err
		}
		line, rest, complete := bytes.Cut(data, []byte("\n"))
		data = rest
		if !complete && r.Truncated {
			out.Omitted++ // cut by the read's byte limit
			lines = append(lines, logLine{cut: true})
			break
		}
		out.Lines++
		if len(line)+1 > MaxLine {
			out.Omitted++
			lines = append(lines, logLine{cut: true})
			continue
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		at, msg, dated := SplitTimestamp(line)
		if !dated {
			msg = line
		}
		o, v := recognize(msg)
		lines = append(lines, logLine{text: string(msg), at: at, dated: dated, claimed: v == Signal, unclear: v == Omitted})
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
		requests.add(loggedFailure{o, len(lines) - 1})
	}
	x := extractFailures(ctx, lines, r)
	if err := ctx.Err(); err != nil {
		return Reading{}, err
	}
	for _, l := range lines {
		if l.unclear && !l.read {
			out.Omitted++ // neither a request nor part of a failure
		}
	}
	unread := out.Omitted
	sanitizer := NewSanitizer()
	if requests.records == 0 {
		out.Output = sanitizer.excerpt(x.output)
	}
	probed := x.probes.observations(r)
	if len(probed) > 0 && len(x.failures) == 0 && r.Ending != EndingFailed {
		out.Output = investigation.ReportedReason{} // the probe explains the run, not its last words
	}
	out.Recognized += x.found + len(probed)
	// Merge both kinds in line order.
	shown := map[int]string{}
	ids := map[uint64]string{}
	candidates := requests.candidates()
	for i, f := range x.failures {
		if err := ctx.Err(); err != nil {
			return Reading{}, err
		}
		o := failureObservation(f, r, i+1, sanitizer)
		if f.pattern != 0 {
			ids[f.pattern] = o.ID
		}
		shown[f.first] = o.ID
		if o.EvidenceAt.IsZero() {
			out.Undated++
		}
		for len(candidates) > 0 && candidates[0].line < f.first {
			out.Observations = append(out.Observations, candidates[0].o)
			candidates = candidates[1:]
		}
		out.Observations = append(out.Observations, o)
	}
	for _, req := range candidates {
		out.Observations = append(out.Observations, req.o)
	}
	// Probe requests span the read, so they come last, where a caller that
	// keeps the newest observations keeps them.
	out.Observations = Bound(append(out.Observations, probed...), 0, MaxObservations)
	out.Evidence = x.evidence(r, lines, func(f failure) string {
		if f.pattern != 0 {
			return ids[f.pattern]
		}
		return shown[f.first]
	})
	out.Evidence.addRequests(requests, out.Observations, lines)
	out.Evidence.Omissions.Unread = unread
	out.Omitted += out.Evidence.Omissions.Failures + out.Evidence.Omissions.Requests
	if err := ctx.Err(); err != nil {
		return Reading{}, err
	}
	return out, nil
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
