package main

import (
	"bytes"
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

// endSeen reports that nothing shows the log's last record to be unread.
func (r localLogRead) endSeen() bool { return r.coverage == nil || !r.coverage.NewestUnverified }

// joined is the read as one text, each segment starting on a line of its own,
// and the line each segment starts at.
func (r localLogRead) joined() ([]byte, []int) {
	parts := r.parts()
	if len(parts) == 1 {
		return parts[0].data, []int{0}
	}
	var out []byte
	starts, line := make([]int, len(parts)), 0
	for i, part := range parts {
		starts[i] = line
		out = append(out, part.data...)
		if part.open {
			out = append(out, '\n')
		}
		line = bytes.Count(out, []byte("\n"))
	}
	return out, starts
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
	// selection is the one made among every failure the segments kept, and
	// pinned are the observations a bound must not drop: the ones it cites and
	// those of an earlier segment that leads.
	selection investigation.FailureSelection
	pinned    []string
	// endUnseen: the leading failure comes before records that were not read,
	// so the read cannot show that it ended the run.
	endUnseen bool
	// evidence is each segment's, and omissions sums what is not presented.
	evidence  []*logsignal.Evidence
	omissions logsignal.Omissions
}

// observeRead examines each segment on its own, so no exception or repeat
// count spans an unread interval, and then relates them: a success after one
// may show the recovery of a failure before it (logsignal.Relate). It selects
// among everything the segments kept, and only then the observations to reason
// over. The newest segment with a failure that stands leads, with whatever
// follows it; c holds the evidence that does not come from logs.
// Classification costs far more than the reads, so ctx is checked before each
// record; when it is done, nothing observed so far is returned.
func observeRead(ctx context.Context, c investigation.Case, ev kubernetesEvidence, read localLogRead, t investigation.Target, id string) (segmentedReading, error) {
	parts := read.parts()
	last := len(parts) - 1
	endSeen := read.endSeen()
	base := logContext(ev, read, t, id)
	examined, candidates, first, err := examineParts(ctx, ev, read, base)
	if err != nil {
		return segmentedReading{}, err
	}
	healthy := base.Ending == logsignal.EndingHealthy && !c.LivenessFailing(t)
	selected := investigation.SelectFailure(candidates, healthy)

	out := segmentedReading{omissions: logsignal.Omissions{Exact: true}}
	observed := make([][]investigation.Observation, len(parts))
	named := map[int]string{}
	for i, e := range examined {
		var cited, all []int
		for _, k := range selected.Cited {
			if candidates[k].Segment == i {
				cited, all = append(cited, k-first[i]), append(all, k)
			}
		}
		reading, ids, err := e.Present(ctx, cited)
		if err != nil {
			return segmentedReading{}, err
		}
		segment := func(o string) string { return o }
		if len(parts) > 1 {
			segment = func(o string) string { return id + ".s" + strconv.Itoa(i+1) + strings.TrimPrefix(o, id) }
			for k := range reading.Observations {
				reading.Observations[k].ID = segment(reading.Observations[k].ID)
			}
			reading.Evidence.Rename(segment)
		}
		for n, k := range all {
			named[k] = segment(ids[n])
		}
		out.evidence = append(out.evidence, reading.Evidence)
		out.omissions = out.omissions.Add(reading.Evidence.Omissions)
		out.omissions.Unread += parts[i].dropped
		observed[i] = reading.Observations
		out.Lines += reading.Lines
		out.Examined += reading.Examined
		out.Oversized += reading.Oversized
		out.Recognized += reading.Recognized
		out.Omitted += reading.Omitted + parts[i].dropped
		out.Undated += reading.Undated
		out.Output = reading.Output // the newest segment's
	}
	lead := leadingSegment(c, observed, candidates, selected)
	if slices.ContainsFunc(selected.Cited, func(i int) bool { return candidates[i].Segment < lead }) {
		// A failed request in a newer segment leads: what stood before it is
		// not related to it.
		selected.Earlier += selected.Eligible
		selected.Eligible, selected.Cited = 0, nil
		selected.Result, selected.Reason = investigation.SelectionInsufficient, investigation.ReasonUnconfirmed
	}
	out.selection = selected.For(id, func(k int) string { return named[k] })
	out.pinned = slices.Clone(out.selection.Cited)
	out.endUnseen = lead < last || !endSeen
	for i, obs := range observed {
		for _, o := range obs {
			switch probe := o.Code == investigation.CodeProbeRequestLogged; {
			case i < lead, i < last && probe:
				out.earlier = append(out.earlier, o)
				continue
			case i == lead && lead < last:
				out.pinned = append(out.pinned, o.ID)
			}
			out.Observations = append(out.Observations, o)
		}
	}
	out.omissions.Earlier = len(out.earlier)
	return out, nil
}

// examineParts examines each segment of read on its own, as base describes the
// read, and relates them. It returns every failure they kept and the index of
// each segment's first.
func examineParts(ctx context.Context, ev kubernetesEvidence, read localLogRead, base logsignal.Read) (examined []*logsignal.Examination,
	candidates []investigation.FailureCandidate, first []int, err error) {
	parts, endSeen := read.parts(), read.endSeen()
	last := len(parts) - 1
	base.Identities = logsignal.NewIdentities()
	examined, first = make([]*logsignal.Examination, len(parts)), make([]int, len(parts))
	for i, part := range parts {
		in := base
		in.Truncated = part.capped
		if (i < last || !endSeen) && in.Ending != logsignal.EndingHealthy {
			in.Ending = logsignal.EndingUnknown // this segment's last output is not the run's
		}
		data := part.data
		if i < last && !part.open {
			// An empty cut record: a report that ends here may go on unread.
			data, in.Truncated = append(slices.Clip(data), ' '), true
		}
		if examined[i], err = logsignal.Examine(ctx, data, in); err != nil {
			return nil, nil, nil, err
		}
	}
	logsignal.Relate(examined, endSeen && !parts[last].capped)
	for i, e := range examined {
		first[i] = len(candidates)
		candidates = append(candidates, e.Candidates(i)...)
	}
	corroborate(ev, read.container, candidates)
	return examined, candidates, first, nil
}

// leadingSegment is the newest segment that reports a failure: the one the
// selection cites from, or a later one whose failed requests support a
// finding of their own. Without either it is the last.
func leadingSegment(c investigation.Case, observed [][]investigation.Observation, candidates []investigation.FailureCandidate, s investigation.Selected) int {
	from := -1
	for n, i := range s.Cited { // the earliest that is cited
		if at := candidates[i].Segment; n == 0 || at < from {
			from = at
		}
	}
	for i := len(observed) - 1; i > from; i-- {
		if reportsFailedRequest(c, observed[i]) {
			return i
		}
	}
	if from < 0 {
		return len(observed) - 1
	}
	return from
}

// corroborate marks the failures that the container's specification agrees
// with: it defines no source for the environment variable reported missing.
func corroborate(ev kubernetesEvidence, container string, candidates []investigation.FailureCandidate) {
	c := focusSpec(ev.pod, container)
	if c == nil {
		return
	}
	for i := range candidates {
		if key := candidates[i].Key; key != "" {
			sources := environmentSources(c, key)
			candidates[i].Corroborated = len(sources) == 1 && sources[0].Reason == investigation.EnvironmentNotSet
		}
	}
}

// reportsFailedRequest asks the engine's own request rules whether
// observations support a finding.
func reportsFailedRequest(c investigation.Case, observations []investigation.Observation) bool {
	if len(observations) == 0 {
		return false
	}
	c.Evidence = append(slices.Clone(c.Evidence), observations...)
	for _, rule := range []func(investigation.Case) (investigation.Result, bool, error){investigation.DiagnoseRoute, investigation.DiagnoseToken} {
		result, matched, err := rule(c)
		if err != nil || !matched {
			continue
		}
		for _, f := range result.Findings {
			if slices.ContainsFunc(observations, func(o investigation.Observation) bool { return slices.Contains(f.Support, o.ID) }) {
				return true
			}
		}
	}
	return false
}

// unrankedFailures counts the failures and failed requests from before an
// unread interval that do not compete with what leads.
func unrankedFailures(s investigation.FailureSelection, earlier []investigation.Observation) int {
	n := s.Earlier
	for _, o := range earlier {
		if o.Code == investigation.CodeRequestFailed {
			n++
		}
	}
	return n
}
