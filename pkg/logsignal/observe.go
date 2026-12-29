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

// MaxRecord is the longest record local analysis reads: the application's
// own bytes, without the kubelet timestamp and the line ending. A longer one
// is skipped and counted, never read by a part. The AI evidence paths have
// limits of their own.
const MaxRecord = 64 << 10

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
	// Startup is whether Kubernetes shows that this run completed startup.
	Startup StartupState
	// Identities relates the segments of one investigation; nil relates
	// nothing outside this read.
	Identities *Identities
	// Login says whether a name that a service refused is a program's login
	// and not possibly a person's. Without it no such name is shown beside
	// a word for a credential.
	Login func(name string) bool
}

// StartupState is what Kubernetes reports of the startup of the very run a read
// covers. The readiness of a later run says nothing of an earlier one.
type StartupState string

const (
	StartupUnknown    StartupState = ""
	StartupIncomplete StartupState = "incomplete" // its startup probe had not succeeded
	StartupComplete   StartupState = "complete"   // it is ready, or its startup probe succeeded
)

// Reading is what Observe recognized in one read. Counts carry no content.
type Reading struct {
	Observations []investigation.Observation
	Lines        int // lines in the read
	Examined     int // records whose text was read
	Oversized    int // records longer than MaxRecord, skipped and counted in Omitted
	Recognized   int // failures recognized, including any beyond MaxObservations
	// Omitted counts records that might be failures but cannot be classified
	// safely, oversized records, a cut last line and recognized failures beyond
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
//
// It treats data as the whole log of a run. A caller that read one in
// segments uses Examine, Relate and Present itself.
func ObserveContext(ctx context.Context, data []byte, r Read) (Reading, error) {
	e, err := Examine(ctx, data, r)
	if err != nil {
		return Reading{}, err
	}
	Relate([]*Examination{e}, !r.Truncated)
	s := investigation.SelectFailure(e.Candidates(0), r.Ending == EndingHealthy)
	out, _, err := e.Present(ctx, s.Cited)
	return out, err
}

// Examine reads the failures and failed requests in data.
func Examine(ctx context.Context, data []byte, r Read) (*Examination, error) {
	if r.Identities == nil {
		r.Identities = NewIdentities()
	}
	e := &Examination{read: r, requests: newRequestGroups()}
	out := &e.reading
	var lines []logLine
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, rest, complete := bytes.Cut(data, []byte("\n"))
		data = rest
		if !complete && r.Truncated {
			out.Omitted++ // cut by the read's byte limit
			lines = append(lines, logLine{cut: true})
			break
		}
		out.Lines++
		line = bytes.TrimSuffix(line, []byte("\r"))
		at, msg, dated := SplitTimestamp(line)
		if !dated {
			msg = line
		}
		if len(msg) > MaxRecord {
			out.Omitted++
			out.Oversized++
			lines = append(lines, logLine{cut: true})
			continue
		}
		out.Examined++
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
		e.requests.add(loggedFailure{o, len(lines) - 1})
	}
	e.x = extractFailures(ctx, lines, r)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e.lines, e.records = lines, make([]RecordRef, len(lines))
	for i, l := range lines {
		e.records[i] = refTo(lines, i)
		if l.unclear && !l.read {
			out.Omitted++ // neither a request nor part of a failure
		}
	}
	e.unread = out.Omitted
	return e, nil
}

// Present states what the read reports as observations: at most MaxFailures
// failures, the cited candidates among them, and the failed requests. ids are
// the observations of the cited ones, in their order.
func (e *Examination) Present(ctx context.Context, cited []int) (out Reading, ids []string, err error) {
	out = e.reading
	out.Observations = nil
	r, x := e.read, &e.x
	shown := e.choose(cited)
	sanitizer := NewSanitizer()
	sanitizer.login = r.Login
	if e.requests.records == 0 {
		out.Output = sanitizer.excerpt(x.output)
	}
	probed := x.probes.observations(r)
	if len(probed) > 0 && len(shown) == 0 && r.Ending != EndingFailed {
		out.Output = investigation.ReportedReason{} // the probe explains the run, not its last words
	}
	out.Recognized += x.found + len(probed)
	// Merge both kinds in line order.
	named := map[int]string{}
	requests := e.requests.candidates()
	for n, i := range shown {
		if err := ctx.Err(); err != nil {
			return Reading{}, nil, err
		}
		f := e.candidate(i)
		o := failureObservation(f, r, n+1, sanitizer)
		named[i] = o.ID
		if i >= len(x.kept) {
			out.Recognized++
		}
		if o.EvidenceAt.IsZero() {
			out.Undated++
		}
		for len(requests) > 0 && requests[0].line < f.first {
			out.Observations = append(out.Observations, requests[0].o)
			requests = requests[1:]
		}
		out.Observations = append(out.Observations, o)
	}
	for _, req := range requests {
		out.Observations = append(out.Observations, req.o)
	}
	for _, i := range cited {
		ids = append(ids, named[i])
	}
	// Probe requests span the read, so they come last, where a caller that
	// keeps the newest observations keeps them.
	out.Observations = Bound(append(out.Observations, probed...), ids, MaxObservations)
	out.Evidence = e.evidence(named)
	out.Evidence.addRequests(e.requests, out.Observations, e.records)
	out.Omitted += out.Evidence.Omissions.Failures + out.Evidence.Omissions.Requests
	if err := ctx.Err(); err != nil {
		return Reading{}, nil, err
	}
	return out, ids, nil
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
