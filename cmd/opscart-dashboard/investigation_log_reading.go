package main

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// parts are the contiguous segments of the read, in log order.
func (r localLogRead) parts() []logSegment {
	if len(r.segments) > 0 {
		return r.segments
	}
	return []logSegment{{data: r.data, capped: r.truncated}}
}

// partial reports that the read does not cover the available log.
func (r localLogRead) partial() bool {
	return r.truncated || r.coverage != nil && !r.coverage.Complete
}

// segmentedReading is what a read's segments yielded. The embedded Reading
// holds the observations the engine reasons over; earlier holds those from
// before an unread interval that a later segment's failure takes precedence
// over. They stay in memory with the diagnosis and are never related to it.
type segmentedReading struct {
	logsignal.Reading
	earlier []investigation.Observation
	// leading is how many of the first Observations belong to an earlier
	// segment whose failure leads; zero when the newest segment leads.
	leading int
	// endUnseen: the leading failure comes before records that were not read,
	// so the read cannot show that it ended the run.
	endUnseen bool
	// evidence is each segment's, and omissions sums what is not presented.
	evidence  []*logsignal.Evidence
	omissions logsignal.Omissions
}

// observeRead classifies each segment on its own, so no exception, recovery
// or repeat count spans an unread interval, and selects the observations to
// reason over. The newest segment that reports a failure leads, with
// whatever follows it; c holds the evidence that does not come from logs.
// Classification costs far more than the reads, so ctx is checked before each
// record; when it is done, nothing observed so far is returned.
func observeRead(ctx context.Context, c investigation.Case, ev kubernetesEvidence, read localLogRead, t investigation.Target, id string) (segmentedReading, error) {
	parts := read.parts()
	last := len(parts) - 1
	endSeen := read.coverage == nil || !read.coverage.NewestUnverified
	observed := make([][]investigation.Observation, len(parts))
	out := segmentedReading{omissions: logsignal.Omissions{Exact: true}}
	names := logsignal.NewIdentities()
	for i, part := range parts {
		in := logContext(ev, read, t, id)
		in.Identities = names
		in.Truncated = part.capped
		if (i < last || !endSeen) && in.Ending != logsignal.EndingHealthy {
			in.Ending = logsignal.EndingUnknown // this segment's last output is not the run's
		}
		data := part.data
		if i < last && !part.open {
			// An empty cut record: a report that ends here may go on unread.
			data, in.Truncated = append(slices.Clip(data), ' '), true
		}
		reading, err := logsignal.ObserveContext(ctx, data, in)
		if err != nil {
			return segmentedReading{}, err
		}
		if len(parts) > 1 {
			segment := func(o string) string { return id + ".s" + strconv.Itoa(i+1) + strings.TrimPrefix(o, id) }
			for k := range reading.Observations {
				reading.Observations[k].ID = segment(reading.Observations[k].ID)
			}
			reading.Evidence.Rename(segment)
		}
		out.evidence = append(out.evidence, reading.Evidence)
		out.omissions = out.omissions.Add(reading.Evidence.Omissions)
		out.omissions.Unread += part.dropped
		observed[i] = reading.Observations
		out.Lines += reading.Lines
		out.Recognized += reading.Recognized
		out.Omitted += reading.Omitted + part.dropped
		out.Undated += reading.Undated
		out.Output = reading.Output // the newest segment's
	}
	lead := last
	for i := last; i >= 0; i-- {
		if reportsFailure(c, observed[i]) {
			lead = i
			break
		}
	}
	out.endUnseen = lead < last || !endSeen
	for i, obs := range observed {
		for _, o := range obs {
			if i < lead || i < last && o.Code == investigation.CodeProbeRequestLogged {
				out.earlier = append(out.earlier, o)
			} else {
				out.Observations = append(out.Observations, o)
			}
		}
	}
	out.omissions.Earlier = len(out.earlier)
	if lead < last {
		for _, o := range observed[lead] {
			if o.Code != investigation.CodeProbeRequestLogged {
				out.leading++
			}
		}
	}
	return out, nil
}

// reportsFailure asks the engine's own log rules whether observations
// support a finding of a failure that was real and not part of a shutdown.
func reportsFailure(c investigation.Case, observations []investigation.Observation) bool {
	if len(observations) == 0 {
		return false
	}
	c.Evidence = append(slices.Clone(c.Evidence), observations...)
	for _, rule := range []func(investigation.Case) (investigation.Result, bool, error){
		investigation.DiagnoseRoute, investigation.DiagnoseToken, investigation.DiagnoseApplicationFailure} {
		result, matched, err := rule(c)
		if err != nil || !matched {
			continue
		}
		for _, f := range result.Findings {
			if slices.ContainsFunc(observations, func(o investigation.Observation) bool {
				failure := o.Detail.Failure
				return slices.Contains(f.Support, o.ID) && failure.Disposition == investigation.DispositionNone &&
					failure.Phase != investigation.PhaseShutdown
			}) {
				return true
			}
		}
	}
	return false
}

// unrankedFailures counts earlier observations that report a failure.
func unrankedFailures(earlier []investigation.Observation) int {
	n := 0
	for _, o := range earlier {
		if o.Code == investigation.CodeApplicationFailure && o.Detail.Failure.Disposition == investigation.DispositionNone ||
			o.Code == investigation.CodeRequestFailed {
			n++
		}
	}
	return n
}
