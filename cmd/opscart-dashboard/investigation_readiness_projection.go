package main

import (
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// The readiness projection is the minimal, immutable slice of one analysis
// pass that the investigation planner needs: current application container
// status and kubelet readiness probe failures, joined by pod UID. It is built
// once per pass from the same snapshot as the rest of the scan and makes no
// Kubernetes call. It keeps only names, IDs, times, counts and HTTP codes;
// never messages, log lines, env, command arguments or Kubernetes objects.
//
// Allocation bounds. At most readinessMaxPods pods are retained, each with at
// most readinessMaxContainers containers and readinessMaxProbes probe events.
// Container names are DNS labels (at most 63 bytes) and container IDs at most
// readinessMaxIDBytes, so a retained pod is a few KiB and a full projection a
// few MiB at worst. Building it transiently holds one parsed record per
// probe-related event and a bounded set of candidates. It never indexes
// every pod.
//
// Truncation is never silent. When pods are dropped, an absent key has
// uncertain coverage. A pod with too many containers is refused since a
// partial container list changes attribution. Dropped probe events are
// counted per pod.
const (
	readinessMaxPods       = 512
	readinessMaxContainers = 16
	readinessMaxProbes     = 16
	readinessMaxIDBytes    = 128
)

type readinessProjection struct {
	cluster         string
	podsAvailable   bool
	eventsAvailable bool
	// Collection times are when acquisition recorded each kind's current
	// set (ResourceState.ObservedAt). Zero means unknown, never page time.
	podsCollectedAt   time.Time
	eventsCollectedAt time.Time
	pods              map[string]readinessPod // namespace/name
	podsDropped       int
	unjoinedEvents    int // probe events whose pod identity did not verify
}

type readinessPod struct {
	uid                 string
	podScoped           bool                 // its own incident subject (ownership.Identity.PodScoped)
	containers          []readinessContainer // spec order
	containersTruncated bool
	probes              []readinessProbe // newest first
	excluded            readinessExclusions
}

// readinessContainer is one application container. statusKnown is false
// when its current status is absent, duplicated or has no single state; the
// remaining fields are then meaningless.
type readinessContainer struct {
	name        string
	statusKnown bool
	containerID string    // current running container only
	startedAt   time.Time // current running start only
	restarts    int
	running     bool
	ready       bool
}

// readinessProbe is one kubelet readiness failure for a verified pod.
// container is empty for an event without fieldPath. at is the latest
// occurrence, zero when the event carries none. status is zero unless the
// message states an HTTP status code.
type readinessProbe struct {
	id        string
	container string
	at        time.Time
	status    int
}

// readinessExclusions counts probe-related events for a verified pod that
// were not accepted as readiness failures.
type readinessExclusions struct {
	liveness, startup, otherUnhealthy int
	malformedPath, nonApplication     int
	probesDropped                     int
}

// eventExclusion is why an event is not a readiness failure.
type eventExclusion int

const (
	eventAccepted eventExclusion = iota
	eventUnrelated
	eventUnidentified
	eventLiveness
	eventStartup
	eventOtherUnhealthy
	eventMalformedPath
	eventNonApplication
)

func buildReadinessProjection(cluster string, pods []*corev1.Pod, events []*corev1.Event,
	podsAvailable, eventsAvailable bool, podsAt, eventsAt time.Time) *readinessProjection {
	p := &readinessProjection{cluster: cluster, podsAvailable: podsAvailable,
		eventsAvailable: eventsAvailable, podsCollectedAt: podsAt, eventsCollectedAt: eventsAt,
		pods: map[string]readinessPod{}}
	if !podsAvailable {
		return p
	}
	var byUID map[string][]podEvent
	if eventsAvailable {
		var indexed int
		byUID, indexed = p.indexEvents(events)
		p.unjoinedEvents += indexed
	}
	p.selectPods(pods, byUID)
	return p
}

// podEvent is a parsed probe-related event awaiting its pod.
type podEvent struct {
	key   string // involved object namespace/name
	probe readinessProbe
	why   eventExclusion
}

// indexEvents parses probe-related events by involved pod UID. An event joins
// only the pod whose namespace, name and UID all match; nothing joins on name
// alone. Events without verifiable identity are counted as unjoined here; the
// count of indexed events lets the caller count the rest.
func (p *readinessProjection) indexEvents(events []*corev1.Event) (map[string][]podEvent, int) {
	byUID := map[string][]podEvent{}
	indexed := 0
	for _, event := range events {
		probe, why := parseReadinessEvent(event)
		switch why {
		case eventUnrelated:
			continue
		case eventUnidentified:
			p.unjoinedEvents++
			continue
		}
		ref := event.InvolvedObject
		byUID[string(ref.UID)] = append(byUID[string(ref.UID)],
			podEvent{key: ref.Namespace + "/" + ref.Name, probe: probe, why: why})
		indexed++
	}
	return byUID, indexed
}

func (pod *readinessPod) add(ev podEvent) {
	switch ev.why {
	case eventAccepted:
		pod.probes = append(pod.probes, ev.probe)
	case eventLiveness:
		pod.excluded.liveness++
	case eventStartup:
		pod.excluded.startup++
	case eventOtherUnhealthy:
		pod.excluded.otherUnhealthy++
	case eventMalformedPath:
		pod.excluded.malformedPath++
	case eventNonApplication:
		pod.excluded.nonApplication++
	}
}

// newestProbes orders events newest first, unknown times last, ties by ID,
// and keeps the cap. The result never shares storage with the input.
func newestProbes(probes []readinessProbe, excluded *readinessExclusions) []readinessProbe {
	sort.Slice(probes, func(i, j int) bool {
		a, b := probes[i], probes[j]
		if a.at.IsZero() != b.at.IsZero() {
			return !a.at.IsZero()
		}
		if !a.at.Equal(b.at) {
			return a.at.After(b.at)
		}
		return a.id < b.id
	})
	if len(probes) > readinessMaxProbes {
		excluded.probesDropped += len(probes) - readinessMaxProbes
		probes = probes[:readinessMaxProbes]
	}
	return append([]readinessProbe(nil), probes...)
}

// readinessContainers projects application containers from the spec, with
// status matched by exact name. A container without a usable current status
// stays listed with statusKnown false. No last-termination state is read.
func readinessContainers(pod *corev1.Pod) ([]readinessContainer, bool) {
	specs := pod.Spec.Containers
	truncated := len(specs) > readinessMaxContainers
	if truncated {
		specs = specs[:readinessMaxContainers]
	}
	out := make([]readinessContainer, 0, len(specs))
	for i := range specs {
		out = append(out, readinessStatus(pod, specs[i].Name))
	}
	return out, truncated
}

// currentStatus reads the current run only. A waiting container's status ID
// names its previous run, so only a running container contributes an ID and
// start time.
func currentStatus(name string, s corev1.ContainerStatus) readinessContainer {
	states := 0
	for _, set := range []bool{s.State.Waiting != nil, s.State.Running != nil,
		s.State.Terminated != nil} {
		if set {
			states++
		}
	}
	if states != 1 || s.RestartCount < 0 {
		return readinessContainer{name: name}
	}
	c := readinessContainer{name: name, statusKnown: true, restarts: int(s.RestartCount),
		ready: s.Ready, running: s.State.Running != nil}
	if c.running {
		c.startedAt = s.State.Running.StartedAt.Time
		if len(s.ContainerID) <= readinessMaxIDBytes {
			c.containerID = s.ContainerID
		}
	}
	return c
}

// Kubelet probe event messages are "<Type> probe failed: <output>". HTTP
// output is exactly "HTTP probe failed with statuscode: <code>".
const (
	readinessFailedPrefix = "Readiness probe failed:"
	livenessFailedPrefix  = "Liveness probe failed:"
	startupFailedPrefix   = "Startup probe failed:"
	httpStatusPrefix      = "HTTP probe failed with statuscode: "
	readinessIDPrefix     = "kev:"
)

// parseReadinessEvent accepts only a kubelet Warning "Unhealthy" event whose
// message reports a failed readiness probe, involving a Pod with namespace,
// name and UID. Liveness, startup, errored probes and malformed fieldPaths are
// distinguished rather than accepted. The message is read, never retained.
func parseReadinessEvent(event *corev1.Event) (readinessProbe, eventExclusion) {
	if event == nil || event.Type != corev1.EventTypeWarning || event.Reason != "Unhealthy" ||
		!kubeletReported(event) {
		return readinessProbe{}, eventUnrelated
	}
	msg := strings.TrimSpace(event.Message)
	switch {
	case strings.HasPrefix(msg, livenessFailedPrefix):
		return readinessProbe{}, identified(event, eventLiveness)
	case strings.HasPrefix(msg, startupFailedPrefix):
		return readinessProbe{}, identified(event, eventStartup)
	case !strings.HasPrefix(msg, readinessFailedPrefix):
		return readinessProbe{}, identified(event, eventOtherUnhealthy)
	}
	if why := identified(event, eventAccepted); why != eventAccepted {
		return readinessProbe{}, why
	}
	name, scope := parseFieldPath(event.InvolvedObject.FieldPath)
	switch scope {
	case pathMalformed:
		return readinessProbe{}, eventMalformedPath
	case pathNonApplication:
		return readinessProbe{}, eventNonApplication
	}
	at, _ := eventOccurrence(event)
	return readinessProbe{id: readinessIDPrefix + string(event.UID), container: name, at: at,
		status: httpStatus(strings.TrimPrefix(msg, readinessFailedPrefix))}, eventAccepted
}

// kubeletReported accepts an event whose reporter is the kubelet, by the
// legacy source component, the reporting controller, or both in agreement.
func kubeletReported(event *corev1.Event) bool {
	component, controller := event.Source.Component, event.ReportingController
	return (component != "" || controller != "") &&
		(component == "" || component == "kubelet") &&
		(controller == "" || controller == "kubelet")
}

// identified returns why unless the event lacks verifiable pod identity.
func identified(event *corev1.Event, why eventExclusion) eventExclusion {
	ref := event.InvolvedObject
	if ref.Kind != "Pod" || ref.Name == "" || ref.UID == "" || event.Namespace == "" ||
		ref.Namespace != event.Namespace || !safeEventUID(string(event.UID)) {
		return eventUnidentified
	}
	return why
}

// safeEventUID accepts a Kubernetes UID shape, which keeps the derived
// evidence ID within the planner's ID rules.
func safeEventUID(uid string) bool {
	if uid == "" || len(uid) > 60 {
		return false
	}
	for _, r := range uid {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

type pathScope int

const (
	pathPod pathScope = iota
	pathApplication
	pathNonApplication
	pathMalformed
)

// parseFieldPath reads the kubelet's container reference. Only
// spec.containers{name} names an application container; an empty path is
// pod-scoped; anything else is never attributed.
func parseFieldPath(path string) (string, pathScope) {
	if path == "" {
		return "", pathPod
	}
	for _, ref := range []struct {
		prefix string
		scope  pathScope
	}{{"spec.containers{", pathApplication}, {"spec.initContainers{", pathNonApplication},
		{"spec.ephemeralContainers{", pathNonApplication}} {
		if name, ok := strings.CutPrefix(path, ref.prefix); ok {
			name, ok = strings.CutSuffix(name, "}")
			if !ok || !dnsLabel(name) {
				return "", pathMalformed
			}
			if ref.scope != pathApplication {
				return "", ref.scope
			}
			return name, ref.scope
		}
	}
	return "", pathMalformed
}

func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// httpStatus returns the code only when the probe output is exactly the
// kubelet's HTTP failure text; other digits in the output are not a status.
func httpStatus(output string) int {
	code, ok := strings.CutPrefix(strings.TrimSpace(output), httpStatusPrefix)
	if !ok || len(code) != 3 {
		return 0
	}
	n := 0
	for _, r := range code {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	if n < 100 || n > 599 {
		return 0
	}
	return n
}

// eventOccurrence is the latest known occurrence of a possibly repeated
// event: series last observation, then the legacy last timestamp, then the
// event time, then the first timestamp. The object's creation time records
// an API write, not an occurrence, and is not used.
func eventOccurrence(event *corev1.Event) (time.Time, bool) {
	switch {
	case event.Series != nil && !event.Series.LastObservedTime.IsZero():
		return event.Series.LastObservedTime.Time, true
	case !event.LastTimestamp.IsZero():
		return event.LastTimestamp.Time, true
	case event.Count > 1 || (event.Series != nil && event.Series.Count > 1):
		// First observation alone cannot date the latest occurrence.
		return time.Time{}, false
	case !event.EventTime.IsZero():
		return event.EventTime.Time, true
	case !event.FirstTimestamp.IsZero():
		return event.FirstTimestamp.Time, true
	}
	return time.Time{}, false
}
