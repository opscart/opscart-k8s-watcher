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
}

// observeRead classifies each segment on its own, so no exception, recovery
// or repeat count spans an unread interval, and selects the observations to
// reason over. The newest segment that reports a failure leads, with
// whatever follows it; c holds the evidence that does not come from logs.
// Classification costs far more than the reads, so ctx is checked before each
// segment; when it is done, nothing observed so far is returned.
func observeRead(ctx context.Context, c investigation.Case, ev kubernetesEvidence, read localLogRead, t investigation.Target, id string) (segmentedReading, error) {
	parts := read.parts()
	last := len(parts) - 1
	endSeen := read.coverage == nil || !read.coverage.NewestUnverified
	observed := make([][]investigation.Observation, len(parts))
	var out segmentedReading
	for i, part := range parts {
		if err := ctx.Err(); err != nil {
			return segmentedReading{}, err
		}
		in := logContext(ev, read, t, id)
		in.Truncated = part.capped
		if (i < last || !endSeen) && in.Ending != logsignal.EndingHealthy {
			in.Ending = logsignal.EndingUnknown // this segment's last output is not the run's
		}
		data := part.data
		if i < last && !part.open {
			// An empty cut record: a report that ends here may go on unread.
			data, in.Truncated = append(slices.Clip(data), ' '), true
		}
		reading := logsignal.Observe(data, in)
		if len(parts) > 1 {
			for k := range reading.Observations {
				o := &reading.Observations[k]
				o.ID = id + ".s" + strconv.Itoa(i+1) + strings.TrimPrefix(o.ID, id)
			}
		}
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
	if lead < last {
		for _, o := range observed[lead] {
			if o.Code != investigation.CodeProbeRequestLogged {
				out.leading++
			}
		}
	}
	return out, nil
}

// trimObservations keeps the newest observations within a bound, after the
// first leading ones: a failure that leads must not be displaced by later
// observations that report none.
func trimObservations(obs []investigation.Observation, leading, keep int) []investigation.Observation {
	leading = min(leading, keep)
	return append(slices.Clone(obs[:leading]), obs[len(obs)-(keep-leading):]...)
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
