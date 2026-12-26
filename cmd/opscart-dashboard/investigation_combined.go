package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// Unified local investigation of one pod: the Kubernetes evidence a caller
// already read and, only when an operator explicitly asked, one bounded log
// read of one selected container run, combined by investigation.DiagnoseLocal.
// It consults neither the AI settings nor the log transmission policy, calls
// no provider and keeps no log bytes: only the observations logsignal
// derives. Page rendering passes no reads, so it never fetches a log.

// Bounds of one combined Case. With a log read, the Kubernetes observations
// leave room for the read's own observations; the newest log observations
// are kept, as logsignal keeps them.
const combinedKubernetesObservations = 40

// combinedDiagnosis is the Case built from the evidence, what each read
// contributed and the engine's result. Omitted counts Kubernetes
// observations dropped by the bound.
type combinedDiagnosis struct {
	Case    investigation.Case
	Reads   []investigation.LogRead
	Local   investigation.Local
	Omitted int
}

// diagnoseCombined builds one Case for subject from ev and the reads, in
// order, and diagnoses it. A read's outcome is ReadLines or ReadEmpty only
// when its content was examined; its data is read here and not retained.
func diagnoseCombined(subject investigation.Target, ev kubernetesEvidence, access investigation.LogAccess,
	reads []localLogRead, now time.Time) (combinedDiagnosis, error) {
	limit := maxKubernetesObservations
	if len(reads) > 0 {
		limit = combinedKubernetesObservations
	}
	b := newCaseBuilder("local", subject, ev, now, limit)
	d := combinedDiagnosis{Omitted: b.omitted}
	c := b.c
	room := maxKubernetesObservations - len(c.Evidence) - len(reads)
	for i, read := range reads {
		t := subject
		t.PodName, t.PodUID, t.Container, t.Recency = ev.pod.Name, string(ev.pod.UID), read.container, read.recency
		t.Run = investigation.Run{ContainerID: read.containerID}
		r := investigation.LogRead{ID: "log" + strconv.Itoa(i+1), Target: t, Outcome: read.outcome,
			CollectedAt: read.collectedAt, Truncated: read.truncated}
		if read.outcome == investigation.ReadLines {
			reading := logsignal.Observe(read.data, logContext(ev, read, t, r.ID))
			obs := reading.Observations
			checks := environmentChecks(ev, obs)
			c.Evidence, room = append(c.Evidence, checks...), room-len(checks)
			if keep := max(room, 0); len(obs) > keep {
				reading.Omitted += len(obs) - keep
				obs = obs[len(obs)-keep:]
			}
			room -= len(obs)
			r.Lines, r.Recognized, r.Omitted, r.Output = reading.Lines, reading.Recognized, reading.Omitted, reading.Output
			if reading.Lines == 0 {
				r.Outcome = investigation.ReadEmpty
			}
			c.Evidence = append(c.Evidence, obs...)
		}
		d.Reads = append(d.Reads, r)
	}
	d.Case = c
	local, err := investigation.DiagnoseLocal(investigation.LocalInput{Case: c, Logs: access, Reads: d.Reads})
	if err != nil {
		return d, err
	}
	d.Local = local
	return d, nil
}

// runEnding is how the run a read covers stands or ended, from the pod
// status and events already read. A run the kubelet stopped for a failed
// probe did not end by itself, whatever its exit code.
func runEnding(ev kubernetesEvidence, read localLogRead) logsignal.Ending {
	_, status, found := focusedLogTarget(ev.pod, read.container)
	if !found || status == nil {
		return logsignal.EndingUnknown
	}
	ended := status.State.Terminated
	if last := status.LastTerminationState.Terminated; last != nil && last.ContainerID == read.containerID {
		ended = last
	}
	switch {
	case ended == nil || ended.ContainerID != read.containerID:
		if status.State.Running == nil || status.ContainerID != read.containerID {
			return logsignal.EndingUnknown
		}
		if status.Ready {
			return logsignal.EndingHealthy
		}
		return logsignal.EndingUnready
	case ended.ExitCode == 0:
		return logsignal.EndingClean
	case ended.Reason == "OOMKilled" || ended.Signal > 0 || ended.ExitCode == 137 || ended.ExitCode == 143 || killedInRun(ev, read.container, ended):
		return logsignal.EndingStopped
	}
	return logsignal.EndingFailed
}

// killedInRun reports a kubelet Killing event for the container's failed
// probe between the run's start and its end.
func killedInRun(ev kubernetesEvidence, container string, ended *corev1.ContainerStateTerminated) bool {
	const skew = 5 * time.Second
	return slices.ContainsFunc(ev.events, func(e corev1.Event) bool {
		at, known := eventOccurrence(&e)
		return known && e.Reason == "Killing" && kubeletReported(&e) && aboutPod(&e, ev.pod) && probeKillKind(e.Message) != "" &&
			eventContainerName(&e, ev.pod) == container && !at.Before(ended.StartedAt.Time) && !at.After(ended.FinishedAt.Add(skew))
	})
}

// investigationSubject is the investigated workload as ownership resolved
// it. Unverified ownership leaves the workload unknown; it is never derived
// from a name.
func investigationSubject(cluster string, pod *corev1.Pod, id ownership.Identity) investigation.Target {
	t := investigation.Target{Cluster: cluster, Namespace: pod.Namespace}
	switch {
	case id.Standalone():
		t.WorkloadKind, t.WorkloadName, t.WorkloadUID = ownership.KindPod, pod.Name, string(pod.UID)
	case id.Verified():
		t.WorkloadKind, t.WorkloadName, t.WorkloadUID = id.Kind, id.Name, id.UID
	}
	return t
}

// localLogRequest is the execution an operator selected for local log
// analysis: everything the request binds to.
type localLogRequest struct {
	cluster, namespace, pod, podUID string
	workload                        string // the workload label the page showed
	container, containerID          string
	previous                        bool
}

// Rejections of a local log request. None echoes the request.
var (
	errLocalPodReplaced       = errors.New("the selected pod was replaced")
	errLocalWorkloadMismatch  = errors.New("the pod no longer belongs to the selected workload")
	errLocalContainerUnknown  = errors.New("container not found in the pod")
	errLocalRunChanged        = errors.New("the selected container run is no longer the one Kubernetes reports")
	errLocalRunUnavailable    = errors.New("the selected container run has no log to analyze")
	errLocalCurrentNotRunning = errors.New("the container's current run is not running; select its previous run")
)

// selectedRun is the container ID of the run a log read serves, or why no
// read serves the selection. The kubelet serves a current read from the
// running container, else the terminated one; while a restarted container
// waits, a current read would return the previous run again, so it is
// refused rather than read twice or relabelled.
func selectedRun(status *corev1.ContainerStatus, previous bool) (string, error) {
	if status == nil {
		return "", errLocalRunUnavailable
	}
	if previous {
		if last := status.LastTerminationState.Terminated; last != nil && last.ContainerID != "" {
			return last.ContainerID, nil
		}
		return "", errLocalRunUnavailable
	}
	switch st := status.State; {
	case st.Running != nil && status.ContainerID != "":
		return status.ContainerID, nil
	case st.Terminated != nil && st.Terminated.ContainerID != "":
		return st.Terminated.ContainerID, nil
	case st.Waiting != nil && status.RestartCount > 0:
		return "", errLocalCurrentNotRunning
	}
	return "", errLocalRunUnavailable
}

// runIdentity is what must not change between the status a read was planned
// from and the status after it, for the read to be attributed to its run.
func runIdentity(status corev1.ContainerStatus) string {
	last := ""
	if t := status.LastTerminationState.Terminated; t != nil {
		last = t.ContainerID
	}
	return fmt.Sprintf("%d|%s|%s", status.RestartCount, status.ContainerID, last)
}

// localLogInvestigation is one explicit local log analysis and the requests
// it made.
type localLogInvestigation struct {
	diagnosis combinedDiagnosis
	ev        kubernetesEvidence
	identity  ownership.Identity
	logReads  int
}

// investigateLocalLogs performs one explicitly requested local log
// analysis: it reads the pod and binds the request to its UID, workload,
// container and run, reads the pod's events and one bounded log of that run
// through the dashboard's reader, confirms in a fresh read of the pod that
// the run did not change, and combines the evidence. It never switches to
// another pod, container or run: a mismatch is an error. A failed or
// unattributable log read is a limitation of the result, not an error. The
// caller has checked that local log reads are permitted.
func (srv *server) investigateLocalLogs(ctx context.Context, client kubernetes.Interface, owners *ownership.Index,
	req localLogRequest) (localLogInvestigation, error) {
	pods := client.CoreV1().Pods(req.namespace)
	pod, err := pods.Get(ctx, req.pod, metav1.GetOptions{})
	if err != nil {
		return localLogInvestigation{}, err
	}
	if string(pod.UID) != req.podUID {
		return localLogInvestigation{}, errLocalPodReplaced
	}
	identity := newOwnerResolver(client, owners).identify(pod)
	if label, _ := investigationIdentityLabels(identity, pod.Name); label != req.workload {
		return localLogInvestigation{}, errLocalWorkloadMismatch
	}
	_, status, found := focusedLogTarget(pod, req.container)
	if !found {
		return localLogInvestigation{}, errLocalContainerUnknown
	}
	// The request names an execution. A selected current run that has since
	// ended is the same execution, now read as the previous run; any other
	// change refuses the request.
	run := "current"
	if req.previous {
		run = "previous"
	}
	previous, err := resolveExecution(status, run, req.containerID)
	if err != nil {
		if _, currentErr := selectedRun(status, false); !req.previous && errors.Is(currentErr, errLocalCurrentNotRunning) {
			return localLogInvestigation{}, errLocalCurrentNotRunning
		}
		return localLogInvestigation{}, err
	}
	req.previous = previous
	runID := req.containerID
	before := runIdentity(*status)
	events, eventsErr := listPodEvents(ctx, client, pod.Namespace, pod.Name, string(pod.UID))
	ev := kubernetesEvidence{pod: pod, events: events, eventsErr: eventsErr, collectedAt: time.Now().UTC()}

	recency := investigation.RecencyCurrent
	if req.previous {
		recency = investigation.RecencyPrevious
	}
	read := localLogRead{container: req.container, containerID: runID, recency: recency}
	opts := &corev1.PodLogOptions{Container: req.container, Previous: req.previous, Timestamps: true,
		TailLines: int64Pointer(investigationLogTailLines), LimitBytes: int64Pointer(investigationLogMaxBytes)}
	data, err := srv.readContainerLog(ctx, client, pod.Namespace, pod.Name, opts)
	read.collectedAt = time.Now().UTC()
	read.outcome = logReadOutcome(err, runID)
	if err == nil {
		read.data, read.truncated = data, int64(len(data)) >= investigationLogMaxBytes
		if !sameRun(ctx, pods, pod, req.container, before) {
			read.outcome, read.data, read.truncated = investigation.ReadUnattributed, nil, false
		}
	}
	d, err := diagnoseCombined(investigationSubject(req.cluster, pod, identity), ev,
		investigation.LogsRequested, []localLogRead{read}, time.Now().UTC())
	read.data = nil // no log bytes outlive the diagnosis
	if err != nil {
		return localLogInvestigation{}, err
	}
	return localLogInvestigation{diagnosis: d, ev: ev, identity: identity, logReads: 1}, nil
}

// sameRun reports that a fresh read of the pod still shows the same pod UID
// and the container's run identity as before.
func sameRun(ctx context.Context, pods podGetter, pod *corev1.Pod, container, before string) bool {
	after, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil || after.UID != pod.UID {
		return false
	}
	_, status, _ := focusedLogTarget(after, container)
	return status != nil && runIdentity(*status) == before
}

type podGetter interface {
	Get(context.Context, string, metav1.GetOptions) (*corev1.Pod, error)
}

// logReadOutcome classifies a log read's error without retaining it. A
// kubelet retrieval error for the read's own execution means Kubernetes
// retains no log for it; one naming another container is a failed read.
func logReadOutcome(err error, containerID string) investigation.ReadOutcome {
	if unavailable, attributed := kubeletLogUnavailable(err, containerID); unavailable {
		if attributed {
			return investigation.ReadUnavailable
		}
		return investigation.ReadFailed
	}
	switch {
	case err == nil:
		return investigation.ReadLines
	case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
		return investigation.ReadDenied
	case errors.Is(err, context.DeadlineExceeded), apierrors.IsTimeout(err):
		return investigation.ReadTimeout
	case apierrors.IsNotFound(err), apierrors.IsBadRequest(err) &&
		strings.Contains(err.Error(), "previous terminated container"):
		return investigation.ReadUnavailable
	}
	return investigation.ReadFailed
}

// localLogTargets lists the runs an operator may select for local log
// analysis, init containers first, previous before current, with the
// container ID each read must still serve. A waiting container has no
// current run to list.
func localLogTargets(pod *corev1.Pod) []diagLogTarget {
	var out []diagLogTarget
	for _, c := range podLogContainers(pod) {
		for _, run := range c.Runs {
			out = append(out, diagLogTarget{Container: c.Name, Init: c.Init, Run: run.Run, ContainerID: run.ContainerID,
				preferred: run.Run == c.DefaultRun})
		}
	}
	return slices.Clip(out[:min(len(out), maxLocalLogTargets)])
}

const maxLocalLogTargets = 12
