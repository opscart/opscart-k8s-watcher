package main

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Which failures of a log an excerpt is about. The local engine examines the
// very bytes the excerpt is taken from, each segment of the read on its own,
// and says where the failures stand; the excerpt's own rules then read those
// lines from the log. Lines are counted in the joined read.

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
	// primary is where the failure that the engine selected starts. It is
	// empty when nothing separates several.
	primary map[int]bool
	// segments are the first lines of the read's segments after the first.
	// What the application wrote before each of them was not read.
	segments []int
	// endUnread says that the log's last records were not read either.
	endUnread bool
}

// beforeUnread reports a line that unread records follow.
func (f logFailures) beforeUnread(line int) bool {
	return len(f.segments) > 0 && line < f.segments[len(f.segments)-1]
}

// locateFailures examines read. chosen says that the operator selected the
// container or run.
func locateFailures(ctx context.Context, ev kubernetesEvidence, read localLogRead, chosen bool) (logFailures, error) {
	// A success beyond records that were not read settles a failure only when
	// both are known to be of the same run.
	in := logContext(ev, read, investigation.Target{PodUID: string(ev.pod.UID),
		Container: read.container, Run: investigation.Run{ContainerID: read.containerID}}, "log")
	well := in.Ending == logsignal.EndingHealthy && !chosen && !recentlyFailed(ev, read)
	out := logFailures{starts: map[int]logsignal.Report{}, stated: map[int]bool{}, leadOnly: well, primary: map[int]bool{}}
	examined, candidates, first, err := examineParts(ctx, ev, read, in)
	if err != nil {
		return logFailures{}, err
	}
	selected := investigation.SelectFailure(candidates, well)
	_, starts := read.joined()
	out.segments, out.endUnread = starts[1:], !read.endSeen()
	type located struct {
		logsignal.Report
		segment int
	}
	var reports []located
	for i, e := range examined {
		end := len(candidates)
		if i+1 < len(first) {
			end = first[i+1]
		}
		own := selected // its candidates are counted from the segment's first
		own.Cited = nil
		for _, k := range selected.Cited {
			if k >= first[i] && k < end {
				own.Cited = append(own.Cited, k-first[i])
			}
		}
		for _, r := range e.Reports(candidates[first[i]:end], own) {
			reports = append(reports, located{r, i})
			r.First, r.Last = r.First+starts[i], r.Last+starts[i]
			if selected.Result == investigation.SelectionSelected && r.Of(selected.Cited[0]-first[i]) && !r.Again {
				out.primary[r.First] = true
			}
			if known, ok := out.starts[r.First]; !ok || known.Standing != logsignal.StandingLead {
				out.starts[r.First] = r
			}
		}
	}
	left := maxStatedReports
	for _, lead := range []bool{true, false} {
		for i := len(reports) - 1; i >= 0 && left > 0; i-- { // the latest first
			if r := reports[i]; !r.Again && (r.Standing == logsignal.StandingLead) == lead {
				for _, line := range examined[r.segment].Stated(r.Report) {
					out.stated[line+starts[r.segment]] = true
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

// selects reports that the failure the engine selected starts from line start
// to line end.
func (f logFailures) selects(start, end int) bool {
	for line := range f.primary {
		if line >= start && line <= end {
			return true
		}
	}
	return false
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
