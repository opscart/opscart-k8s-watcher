package main

import (
	"errors"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// Adapter refusals. Each is returned instead of an Input whose contract could
// not represent the uncertainty honestly.
var (
	errReadinessNoPods         = errors.New("readiness: pod snapshot unavailable")
	errReadinessNoEvents       = errors.New("readiness: warning events unavailable")
	errReadinessIdentity       = errors.New("readiness: incident identity does not verify")
	errReadinessNotRetained    = errors.New("readiness: focus pod has no readiness signal in this scan")
	errReadinessTruncated      = errors.New("readiness: projection truncated; focus pod coverage unknown")
	errReadinessStatusUnknown  = errors.New("readiness: application container status incomplete")
	errReadinessInvalidFinding = errors.New("readiness: unsupported log finding")
)

// readinessPodID is the evidence ID of the pod status snapshot. Probe events
// use readinessIDPrefix and log findings logFindingIDPrefix, so IDs from the
// three sources cannot collide.
const (
	readinessPodID     = "pod-status"
	logFindingIDPrefix = "log:"
)

// readinessRequest is one assessment of a probe-failure incident. Identity
// comes from the incident store (cluster, fingerprint, last focus pod and
// episode); podUID, if set, is the UID the caller already bound to, such as
// a previewed pod. Time, window, budget and staleness are explicit: the
// adapter reads no clock and no availability state.
type readinessRequest struct {
	cluster     string
	namespace   string
	fingerprint string
	pod         string
	podUID      string
	episode     investigation.Episode // zero when the incident history is unknown
	now         time.Time
	window      time.Duration
	budget      int
	stale       bool // the cluster is not Reporting
	logsEnabled bool
	logs        []logFinding
}

// logFinding is structured evidence a log classifier has already produced:
// a caller's prior finding, or the executor's own from an accepted read
// (currentLogResult.findings). lineAt is the original line's own timestamp
// (zero when the line had none); attemptedAt is when the read was attempted.
// containerID is the run the reader confirmed, never copied from current
// status. expiry is only what the classifier found stated; a 401 alone never
// implies it. episode is the episode the finding was collected for, if one
// was recorded.
type logFinding struct {
	currentContext bool // explicit binding to the unnamed dashboard context

	id          string
	kind        investigation.Kind // KindTokenFailure or KindLogRead
	cluster     string
	namespace   string
	podUID      string
	container   string
	containerID string
	episode     investigation.Episode
	lineAt      time.Time
	attemptedAt time.Time
	status      int
	expiry      investigation.Expiry
	outcome     investigation.ReadOutcome
}

// readinessReport is what the adapter excluded or could not see. The planner
// contract has no code for these, so they are returned beside the Input.
type readinessReport struct {
	excluded       readinessExclusions
	unjoinedEvents int
	podsDropped    int
}

// readinessInput binds one incident to a scan's readiness projection. It
// verifies the incident's workload against the focus pod name, the pod's UID
// and the projection's cluster before any record is joined, and refuses when
// the contract could only express a guess.
func readinessInput(p *readinessProjection, req readinessRequest) (investigation.Input, readinessReport, error) {
	var none investigation.Input
	if p == nil || !p.podsAvailable {
		return none, readinessReport{}, errReadinessNoPods
	}
	if req.cluster != p.cluster {
		return none, readinessReport{}, investigation.ErrForeignCluster
	}
	report := readinessReport{unjoinedEvents: p.unjoinedEvents, podsDropped: p.podsDropped}
	if !p.eventsAvailable {
		return none, report, errReadinessNoEvents
	}
	key := req.namespace + "/" + req.pod
	pod, retained := p.pods[key]
	workload, ok := probeWorkload(req.namespace, req.pod, req.fingerprint, pod.podScoped)
	if !ok {
		return none, report, errReadinessIdentity
	}
	ok = retained
	switch {
	case !ok && p.podsDropped > 0:
		return none, report, errReadinessTruncated
	case !ok:
		return none, report, errReadinessNotRetained
	}
	report.excluded = pod.excluded
	if pod.uid == "" || (req.podUID != "" && req.podUID != pod.uid) {
		return none, report, errReadinessIdentity
	}
	containers, ok := pod.planContainers()
	if !ok {
		return none, report, errReadinessStatusUnknown
	}
	evidence := make([]investigation.Evidence, 0, len(pod.probes)+len(req.logs))
	for _, probe := range pod.probes {
		evidence = append(evidence, investigation.Evidence{ID: probe.id,
			Kind: investigation.KindReadinessProbe, Cluster: readinessClusterKey(p.cluster), Namespace: req.namespace,
			PodUID: pod.uid, Container: probe.container, At: probe.at,
			CollectedAt: p.eventsCollectedAt, Status: probe.status})
	}
	for _, f := range req.logs {
		ev, err := f.evidence(p.cluster)
		if err != nil {
			return none, report, err
		}
		evidence = append(evidence, ev)
	}
	return investigation.Input{
		Now:    req.now,
		Window: req.window,
		Budget: req.budget,
		Scope: investigation.Scope{Cluster: readinessClusterKey(p.cluster), Namespace: req.namespace,
			Workload: workload, Episode: req.episode},
		Pod: investigation.Pod{ID: readinessPodID, Cluster: readinessClusterKey(p.cluster), Namespace: req.namespace,
			UID: pod.uid, CollectedAt: p.podsCollectedAt, Containers: containers},
		Access:   investigation.Access{LogsDisabled: !req.logsEnabled, Stale: req.stale},
		Evidence: evidence,
	}, report, nil
}

// probeWorkload returns the canonical probe-failure fingerprint when the
// stored fingerprint is the one incident persistence derives for this pod
// (store.IncidentFingerprint, from the pod's own owner references), so
// write and read stay symmetric and a Pod-scoped pod's record is never
// matched to another pod's legacy workload key, or the reverse.
func probeWorkload(namespace, pod, fingerprint string, podScoped bool) (string, bool) {
	cut := strings.LastIndex(fingerprint, "/")
	if namespace == "" || pod == "" || cut < 0 ||
		store.CanonicalIssueType(fingerprint[cut+1:]) != store.IssueProbeFailure {
		return "", false
	}
	want := store.WorkloadFingerprintForPod(namespace, pod, store.IssueProbeFailure)
	if podScoped {
		want = store.PodFingerprint(namespace, pod, store.IssueProbeFailure)
	}
	return want, fingerprint[:cut]+"/"+store.IssueProbeFailure == want
}

// planContainers converts the projection's containers. The planner's
// Container cannot express unknown readiness, and listing an unknown status
// as unready or ready would be a guess, so any unknown status refuses the
// whole pod. Dropping the container instead could make a multi-container pod
// look single-container and attribute an event without fieldPath.
func (pod readinessPod) planContainers() ([]investigation.Container, bool) {
	if pod.containersTruncated {
		return nil, false
	}
	out := make([]investigation.Container, 0, len(pod.containers))
	for _, c := range pod.containers {
		if !c.statusKnown {
			return nil, false
		}
		out = append(out, investigation.Container{Name: c.name, Running: c.running,
			Ready: c.ready, Run: investigation.Run{ContainerID: c.containerID,
				StartedAt: c.startedAt, Restarts: c.restarts, RestartsKnown: true}})
	}
	return out, true
}

// evidence converts a finding without filling any field it lacks. A finding
// from another cluster rejects the whole input, as the planner would.
func (f logFinding) evidence(cluster string) (investigation.Evidence, error) {
	if f.currentContext && (cluster != "" || f.cluster != "") {
		return investigation.Evidence{}, investigation.ErrForeignCluster
	}
	if f.cluster != "" && f.cluster != cluster {
		return investigation.Evidence{}, investigation.ErrForeignCluster
	}
	if f.id == "" || (f.kind != investigation.KindTokenFailure && f.kind != investigation.KindLogRead) {
		return investigation.Evidence{}, errReadinessInvalidFinding
	}
	key := f.cluster
	if key != "" || f.currentContext {
		key = readinessClusterKey(key)
	}
	return investigation.Evidence{ID: logFindingIDPrefix + f.id, Kind: f.kind,
		Cluster: key, Namespace: f.namespace, PodUID: f.podUID, Container: f.container,
		ContainerID: f.containerID, Episode: f.episode, At: f.lineAt, CollectedAt: f.attemptedAt,
		Status: f.status, Expiry: f.expiry, Outcome: f.outcome}, nil
}

// The dashboard uses "" for its configured current context. The planner
// reserves "" for missing evidence. Escape leading colons to keep keys
// distinct, even for a real context named ":" or "current-context".
// Only use this key inside the planner, never for kubeconfig or storage.
func readinessClusterKey(raw string) string {
	if raw == "" || strings.HasPrefix(raw, ":") {
		return ":" + raw
	}
	return raw
}
