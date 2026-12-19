package investigation

import "time"

const maxIDLength = 64

// validate rejects input before any output exists. A foreign cluster is an
// error rather than a gap so that no result can be built around it. The pod
// snapshot defines the target, so an inconsistent snapshot is invalid rather
// than relabelled as the incident's pod.
func validate(in Input) error {
	if in.Now.IsZero() || in.Window < 0 || in.Scope.Cluster == "" {
		return ErrInvalidInput
	}
	if in.Pod.Cluster != in.Scope.Cluster {
		if in.Pod.Cluster == "" {
			return ErrInvalidInput
		}
		return ErrForeignCluster
	}
	for _, ev := range in.Evidence {
		if ev.Cluster != "" && ev.Cluster != in.Scope.Cluster {
			return ErrForeignCluster
		}
	}
	if !validPod(in) || !validEpisode(in.Scope.Episode, in.Now) {
		return ErrInvalidInput
	}
	seen := map[string]bool{in.Pod.ID: true}
	for _, ev := range in.Evidence {
		if !validID(ev.ID) || seen[ev.ID] || !validEpisode(ev.Episode, in.Now) {
			return ErrInvalidInput
		}
		seen[ev.ID] = true
	}
	return nil
}

// An absent episode is allowed. A reopen count alone cannot identify one.
// Evidence may precede first detection, so only compare FirstSeen with Now.
func validEpisode(e Episode, now time.Time) bool {
	return e.Reopens >= 0 && !e.FirstSeen.After(now) && (e.Known() || e.Reopens == 0)
}

// validPod requires the snapshot to be in the incident's namespace, collected
// no later than the assessment, and internally consistent.
func validPod(in Input) bool {
	p := in.Pod
	if !validID(p.ID) || p.Namespace == "" || p.Namespace != in.Scope.Namespace ||
		p.CollectedAt.After(in.Now) {
		return false
	}
	names := map[string]bool{}
	for _, c := range p.Containers {
		started := c.Run.StartedAt
		if c.Name == "" || names[c.Name] || c.Run.Restarts < 0 || started.After(in.Now) ||
			(!p.CollectedAt.IsZero() && started.After(p.CollectedAt)) {
			return false
		}
		names[c.Name] = true
	}
	return true
}

// validID accepts short opaque identifiers only. The character set keeps log
// lines and commands out of support IDs; it does not prove that an ID carries
// no sensitive value. Trusted adapters assign IDs.
func validID(id string) bool {
	if id == "" || len(id) > maxIDLength {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

// bindTimes rejects an item timed after the assessment or after its own
// collection. Either contradiction makes its times unusable for correlation.
func bindTimes(now time.Time, ev Evidence) (GapCode, bool) {
	switch {
	case ev.At.After(now) || ev.CollectedAt.After(now):
		return GapFutureTime, false
	case !ev.CollectedAt.IsZero() && ev.At.After(ev.CollectedAt):
		return GapInconsistentTime, false
	}
	return "", true
}

// bindPod checks the bindings shared by every pod-scoped item: cluster,
// namespace, pod identity, episode and time. Evidence that passes may still be
// for another container or run.
func bindPod(in Input, ev Evidence) (GapCode, bool) {
	switch {
	case ev.Cluster == "":
		return GapUnknownCluster, false
	case ev.Namespace != in.Scope.Namespace:
		return GapOtherTarget, false
	case ev.PodUID == "" || in.Pod.UID == "":
		return GapUnknownPod, false
	case ev.PodUID != in.Pod.UID:
		return GapReplacedPod, false
	}
	if gap, ok := bindEpisode(in.Scope.Episode, ev.Episode); !ok {
		return gap, false
	}
	return bindTimes(in.Now, ev)
}

// bindRunbook accepts a versioned document for this workload. It may omit its
// cluster and namespace to apply globally, but an explicit namespace must match.
// A match only establishes that a relationship is documented.
func bindRunbook(in Input, ev Evidence) (GapCode, bool) {
	switch {
	case in.Scope.Workload == "" || ev.Workload != in.Scope.Workload || ev.Version == "":
		return GapRunbookMismatch, false
	case ev.Namespace != "" && ev.Namespace != in.Scope.Namespace:
		return GapOtherTarget, false
	case ev.PodUID != "" || ev.Container != "":
		return GapUnsupported, false
	}
	if gap, ok := bindEpisode(in.Scope.Episode, ev.Episode); !ok {
		return gap, false
	}
	return bindTimes(in.Now, ev)
}

// bindEpisode never lets an item recorded for another episode support the
// current one. Without current history, an item that names an episode cannot
// be matched, so only items without one remain local support.
func bindEpisode(current, recorded Episode) (GapCode, bool) {
	switch {
	case !recorded.Known():
		return "", true
	case !current.Known():
		return GapHistoryMissing, false
	case !recorded.FirstSeen.Equal(current.FirstSeen) || recorded.Reopens != current.Reopens:
		return GapPriorEpisode, false
	}
	return "", true
}

// runMatch is how an item was bound to the container's current run.
type runMatch int

const (
	runExcluded runMatch = iota
	runByTime            // only timed at or after the current start
	runByID              // container IDs match
)

// bindRun matches an item to the container's current run. Mismatched IDs
// always exclude. A matching ID cannot override a time before the current
// start: that contradiction is a gap. Time after start alone binds by time,
// which callers treat as weaker than an ID match. The incident's first-seen
// time is never a lower bound, since a log line may precede the incident.
func bindRun(run Run, id string, when time.Time) (runMatch, GapCode) {
	ids := id != "" && run.ContainerID != ""
	if ids && id != run.ContainerID {
		return runExcluded, GapPreviousRun
	}
	timed := !when.IsZero() && !run.StartedAt.IsZero()
	if timed && when.Before(run.StartedAt) {
		if ids {
			return runExcluded, GapInconsistentTime
		}
		return runExcluded, GapPreviousRun
	}
	switch {
	case ids:
		return runByID, ""
	case timed:
		return runByTime, ""
	}
	return runExcluded, GapUnknownRun
}

// container returns the named container in the current pod status.
func container(pod Pod, name string) (Container, bool) {
	if name == "" {
		return Container{}, false
	}
	for _, c := range pod.Containers {
		if c.Name == name {
			return c, true
		}
	}
	return Container{}, false
}

// probeContainer attributes a probe event to a container. An explicit fieldPath
// decides. Without one, only a single-container pod attributes it; in a
// multi-container pod the event stays pod-scoped even if one container is
// unready, and an operator's selection never attributes it.
func probeContainer(pod Pod, ev Evidence) (Container, bool) {
	if ev.Container != "" {
		return container(pod, ev.Container)
	}
	if len(pod.Containers) == 1 {
		return pod.Containers[0], true
	}
	return Container{}, false
}

// latestKnown returns the later of two times, or zero if either is unknown.
func latestKnown(a, b time.Time) time.Time {
	if a.IsZero() || b.IsZero() {
		return time.Time{}
	}
	if b.After(a) {
		return b
	}
	return a
}
