package main

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Which failures of a log an excerpt is about. The local engine examines the
// very bytes the excerpt is taken from and says where the failures stand; the
// excerpt's own rules then read those lines from the log.

const (
	maxStatedReports    = 16        // reports whose message lines are looked up
	recentFailureWindow = time.Hour // in which a restart or failed probe concerns a container that is ready again
)

// logFailures is what the local engine found in one log, by line index. The
// zero value knows nothing, and the excerpt then rests on the log's structure.
type logFailures struct {
	starts map[int]logsignal.Report // by first line
	stated map[int]bool             // lines that say what failed
	// leadOnly: the container is well and nobody asked for it by name, so
	// only failures that keep being reported are evidence.
	leadOnly bool
}

// locateFailures examines data, the log that read describes. chosen says that
// the operator selected the container or run.
func locateFailures(ctx context.Context, ev kubernetesEvidence, read localLogRead, chosen bool) (logFailures, error) {
	in := logContext(ev, read, investigation.Target{}, "log")
	well := in.Ending == logsignal.EndingHealthy && !chosen && !recentlyFailed(ev, read)
	out := logFailures{starts: map[int]logsignal.Report{}, stated: map[int]bool{}, leadOnly: well}
	examined, err := logsignal.Examine(ctx, read.data, in)
	if err != nil {
		return logFailures{}, err
	}
	logsignal.Relate([]*logsignal.Examination{examined}, !read.truncated)
	candidates := examined.Candidates(0)
	corroborate(ev, read.container, candidates)
	reports := examined.Reports(candidates, investigation.SelectFailure(candidates, well))
	for _, r := range reports {
		if known, ok := out.starts[r.First]; !ok || known.Standing != logsignal.StandingLead {
			out.starts[r.First] = r
		}
	}
	left := maxStatedReports
	for _, lead := range []bool{true, false} {
		for i := len(reports) - 1; i >= 0 && left > 0; i-- { // the latest first
			if r := reports[i]; !r.Again && (r.Standing == logsignal.StandingLead) == lead {
				for _, line := range examined.Stated(r) {
					out.stated[line] = true
				}
				left--
			}
		}
	}
	return out, nil
}

// loggedContainerID is the container instance whose log a read returned.
func loggedContainerID(status *corev1.ContainerStatus, previous bool) string {
	if !previous {
		return status.ContainerID
	}
	if last := status.LastTerminationState.Terminated; last != nil {
		return last.ContainerID
	}
	return ""
}

// recentlyFailed reports that the container read, though ready now, restarted
// after a failure or failed a probe a short time before.
func recentlyFailed(ev kubernetesEvidence, read localLogRead) bool {
	recent := func(at time.Time) bool { return !at.IsZero() && read.collectedAt.Sub(at) <= recentFailureWindow }
	if _, status, _ := focusedLogTarget(ev.pod, read.container); status != nil {
		if last := status.LastTerminationState.Terminated; last != nil && last.ExitCode != 0 && recent(last.FinishedAt.Time) {
			return true
		}
	}
	for i := range ev.events {
		e := &ev.events[i]
		if at, known := eventOccurrence(e); known && recent(at) && e.Type == corev1.EventTypeWarning && kubeletReported(e) &&
			(e.Reason == "Unhealthy" || e.Reason == "BackOff") && aboutPod(e, ev.pod) && eventContainerName(e, ev.pod) == read.container {
			return true
		}
	}
	return false
}

// of returns the report that a block from line start to line end shows. One
// that leads goes before others, and one that is set aside after them.
func (f logFailures) of(start, end int) (logsignal.Report, bool) {
	var found logsignal.Report
	ok := false
	order := map[logsignal.Standing]int{logsignal.StandingLead: 2, logsignal.StandingOpen: 1}
	for line := start; line <= end; line++ {
		if r, here := f.starts[line]; here && (!ok || order[r.Standing] > order[found.Standing]) {
			found, ok = r, true
		}
	}
	return found, ok
}

// begins reports that line starts a failure to tell of.
func (f logFailures) begins(line int) bool {
	return f.starts[line].Marked || f.leads(line)
}

// states reports that a failure begun above goes on to say on line what failed.
func (f logFailures) states(line int) bool {
	_, begins := f.starts[line]
	return f.stated[line] && !begins
}

// within reports that line belongs to the report that starts at start, whose
// lines need not look like a continuation, such as a banner.
func (f logFailures) within(start, line int) bool {
	r, ok := f.starts[start]
	_, begins := f.starts[line]
	return ok && line <= r.Last && !begins
}

// leads reports that line starts a failure the engine would present.
func (f logFailures) leads(line int) bool {
	r, ok := f.starts[line]
	return ok && r.Standing == logsignal.StandingLead && !r.Again
}
