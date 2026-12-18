package main

import (
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// readinessPin is the exact target of one current log read. context is the
// raw dashboard context ("" is the configured current context), never the
// planner key. Every field comes from the incident request or the scan the
// planner assessed, and none is replaced by a live value: live state can only
// confirm the pin or stop the investigation.
type readinessPin struct {
	context     string
	namespace   string
	fingerprint string
	episode     investigation.Episode // zero when the incident history is unknown
	pod         string
	podUID      string
	container   readinessContainer // name, current container ID, start, restarts
}

// identityMismatch is a safe reason a target could not be confirmed.
type identityMismatch string

const (
	mismatchNone          identityMismatch = ""
	mismatchUnconfirmed   identityMismatch = "target_unconfirmed"
	mismatchNotFound      identityMismatch = "pod_not_found"
	mismatchLookupDenied  identityMismatch = "lookup_denied"
	mismatchLookupFailed  identityMismatch = "lookup_failed"
	mismatchPodReplaced   identityMismatch = "pod_replaced"
	mismatchContainer     identityMismatch = "container_missing"
	mismatchStatusUnknown identityMismatch = "status_unknown"
	mismatchNotRunning    identityMismatch = "container_not_running"
	mismatchRunReplaced   identityMismatch = "run_replaced"
	mismatchStart         identityMismatch = "start_contradicted"
	mismatchRestarted     identityMismatch = "restarted"
	mismatchContext       identityMismatch = "context_switched"
	mismatchUnpublished   identityMismatch = "not_published"
)

// pinReadTarget pins the planner's proposed read. The step must name the
// assessed pod and one of its containers with a confirmed running run: a
// current container ID and start time. The planner accepts either; the
// executor needs both to verify the run before and after the read.
func pinReadTarget(req readinessRequest, in investigation.Input, step *investigation.Step) (readinessPin, identityMismatch) {
	if step == nil || step.Check != investigation.CheckCurrentLog {
		return readinessPin{}, mismatchUnconfirmed
	}
	t := step.Target
	if t.Cluster != readinessClusterKey(req.cluster) || t.Cluster != in.Scope.Cluster ||
		t.Namespace != req.namespace || t.Workload != in.Scope.Workload ||
		t.PodUID == "" || t.PodUID != in.Pod.UID || !sameEpisode(t.Episode, req.episode) {
		return readinessPin{}, mismatchUnconfirmed
	}
	var match []investigation.Container
	for _, c := range in.Pod.Containers {
		if c.Name == t.Container {
			match = append(match, c)
		}
	}
	if len(match) != 1 {
		return readinessPin{}, mismatchUnconfirmed
	}
	c := match[0]
	if !c.Running || c.Run.ContainerID == "" || c.Run.StartedAt.IsZero() || !c.Run.RestartsKnown ||
		c.Run.ContainerID != t.Run.ContainerID || !c.Run.StartedAt.Equal(t.Run.StartedAt) ||
		c.Run.Restarts != t.Run.Restarts {
		return readinessPin{}, mismatchUnconfirmed
	}
	return readinessPin{context: req.cluster, namespace: req.namespace, fingerprint: req.fingerprint,
		episode: req.episode, pod: req.pod, podUID: t.PodUID,
		container: readinessContainer{name: c.Name, statusKnown: true, containerID: c.Run.ContainerID,
			startedAt: c.Run.StartedAt, restarts: c.Run.Restarts, running: true}}, mismatchNone
}

func sameEpisode(a, b investigation.Episode) bool {
	return a.FirstSeen.Equal(b.FirstSeen) && a.Reopens == b.Reopens
}

// verifyLive confirms a live lookup is still the pinned run. A GET by name
// alone pins nothing: the UID, the container's current ID, start and
// restart count must all be unchanged, and the container still running.
func (p readinessPin) verifyLive(pod livePod, outcome liveOutcome) identityMismatch {
	switch outcome {
	case liveFound:
	case liveNotFound:
		return mismatchNotFound
	case liveDenied:
		return mismatchLookupDenied
	default:
		return mismatchLookupFailed
	}
	if pod.uid == "" || pod.uid != p.podUID {
		return mismatchPodReplaced
	}
	return p.verifyContainer(pod.containers)
}

// verifyPublished confirms the cluster's currently published scan still
// shows the pinned run for the pinned context.
func (p readinessPin) verifyPublished(proj *readinessProjection) identityMismatch {
	switch {
	case proj == nil || !proj.podsAvailable:
		return mismatchUnpublished
	case proj.cluster != p.context:
		return mismatchContext
	}
	pod, ok := proj.pods[p.namespace+"/"+p.pod]
	switch {
	case !ok:
		return mismatchUnpublished
	case pod.uid != p.podUID:
		return mismatchPodReplaced
	case pod.containersTruncated:
		return mismatchStatusUnknown
	}
	if mismatch := p.verifyContainer(pod.containers); mismatch != mismatchNone {
		return mismatch
	}
	if !proj.eventsAvailable {
		return mismatchUnpublished
	}
	return mismatchNone
}

func (p readinessPin) verifyContainer(containers []readinessContainer) identityMismatch {
	var found []readinessContainer
	for _, c := range containers {
		if c.name == p.container.name {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return mismatchContainer
	}
	c, want := found[0], p.container
	switch {
	case !c.statusKnown:
		return mismatchStatusUnknown
	case !c.running:
		return mismatchNotRunning
	case c.containerID == "" || c.containerID != want.containerID:
		return mismatchRunReplaced
	case !c.startedAt.Equal(want.startedAt):
		return mismatchStart
	case c.restarts != want.restarts:
		return mismatchRestarted
	}
	return mismatchNone
}
