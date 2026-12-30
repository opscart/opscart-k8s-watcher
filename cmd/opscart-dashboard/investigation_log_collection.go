package main

import (
	"context"
	"errors"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Log collection for one local analysis (docs/Log-Collection.md): the start
// of the available log and, only when that is not clearly all of it, its
// recent tail. The kubelet applies a byte limit forward from where a tail
// starts, so a tail that reaches its limit has lost its newest lines; only
// then are the newest lines read on their own. An AI log excerpt is taken from
// the same reads (readEvidenceLog); the log viewer and the AI log signals make
// their own.
const (
	logStartMaxBytes int64 = 128 << 10
	logTailLines     int64 = 5000
	logTailMaxBytes  int64 = 2 << 20
	// maxLogRequests bounds one investigation, a retry included.
	maxLogRequests = 3
	// maxRunLogBytes is the most those requests return: a start, a tail and
	// the newest lines, each segment ended with a line ending.
	maxRunLogBytes = int(logStartMaxBytes+logTailMaxBytes+investigationLogMaxBytes) + maxLogRequests
	// identityReserve is kept from the investigation's deadline for the pod
	// read that confirms which execution the log reads served.
	identityReserve = 2 * time.Second
)

// logRequester makes the log requests of one investigation and counts them,
// discarded ones included.
type logRequester struct {
	read     func(context.Context, *corev1.PodLogOptions) ([]byte, error)
	requests int
	bytes    int64
}

func (q *logRequester) exhausted() bool { return q.requests >= maxLogRequests }

// request makes one read; tail 0 reads from the start of the available log.
// The caller has checked that a request is left. capped reports that the
// response reached its limit, so more may have followed.
func (q *logRequester) request(ctx context.Context, container string, previous bool, tail, limit int64) (data []byte, capped bool, err error) {
	opts := &corev1.PodLogOptions{Container: container, Previous: previous, Timestamps: true, LimitBytes: int64Pointer(limit)}
	if tail > 0 {
		opts.TailLines = int64Pointer(tail)
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) > 2*identityReserve {
		bounded, cancel := context.WithDeadline(ctx, deadline.Add(-identityReserve))
		defer cancel()
		ctx = bounded
	}
	q.requests++
	data, err = q.read(ctx, opts)
	q.bytes += int64(len(data))
	if err != nil {
		return nil, false, err
	}
	return data[:min(int64(len(data)), limit)], int64(len(data)) >= limit, nil
}

// collectRunLog reads one run's log. An error of the first read is returned
// as it is, and nothing more is read. A later read that fails leaves what
// was read before it, with coverage that says so.
func (q *logRequester) collectRunLog(ctx context.Context, container string, previous bool) ([]logSegment, logCoverage, error) {
	cov := logCoverage{Gap: gapNone}
	data, capped, err := q.request(ctx, container, previous, 0, logStartMaxBytes)
	if err != nil {
		return nil, cov, err
	}
	start := newLogSegment(data, capped)
	if !capped && !start.open {
		cov.Complete = true
		return []logSegment{start}, cov, nil
	}
	segments := []logSegment{start}
	if q.exhausted() {
		cov.Tail, cov.NewestUnverified, cov.Gap = tailNotRead, true, gapUnexamined
		return segments, cov, nil
	}
	tail, ok := q.tail(ctx, container, previous, logTailLines, logTailMaxBytes, &cov)
	if !ok {
		return segments, cov, nil
	}
	// Two reads that agree on an unterminated last record show that it is how
	// the log ends, not where a response broke off.
	settled := !tail.open || string(tail.data) == string(start.data)
	segments = appendSegment(segments, tail, !capped, &cov)
	if tail.capped {
		cov.TailCut = true
		if q.exhausted() {
			cov.NewestUnverified = true
			return segments, cov, nil
		}
		newest, ok := q.tail(ctx, container, previous, investigationLogTailLines, investigationLogMaxBytes, &cov)
		if !ok {
			return segments, cov, nil
		}
		settled = !newest.open
		segments = appendSegment(segments, newest, false, &cov)
		cov.NewestRead, cov.NewestCut, tail = true, newest.capped, newest
	}
	cov.NewestUnverified = tail.capped || !settled
	cov.Complete = len(segments) == 1 && !cov.NewestUnverified
	return segments, cov, nil
}

// tail reads recent lines. A failed or empty answer after a start that had
// content is recorded as unread: it says nothing about the log's end.
func (q *logRequester) tail(ctx context.Context, container string, previous bool, lines, limit int64, cov *logCoverage) (logSegment, bool) {
	data, capped, err := q.request(ctx, container, previous, lines, limit)
	cov.Tail = tailRead
	if err != nil || len(data) == 0 {
		cov.Tail, cov.NewestUnverified = tailFailed, true
		if cov.Gap == gapNone {
			cov.Gap = gapUnexamined
		}
		return logSegment{}, false
	}
	return newLogSegment(data, capped), true
}

// runIdentityCheck is what a pod read after the log reads shows about the
// execution they were planned for.
type runIdentityCheck string

const (
	identityVerified runIdentityCheck = "verified"
	identityChanged  runIdentityCheck = "changed"
	identityReplaced runIdentityCheck = "pod_replaced"
	identityUnknown  runIdentityCheck = "unknown" // the pod could not be read again
)

// checkRun compares a fresh read of the pod with the pod UID and run
// identity a log read was planned from, and returns the fresh pod.
func checkRun(ctx context.Context, pods podGetter, pod *corev1.Pod, container, before string) (runIdentityCheck, *corev1.Pod) {
	after, err := pods.Get(ctx, pod.Name, metav1.GetOptions{})
	switch {
	case err != nil:
		return identityUnknown, nil
	case after.UID != pod.UID:
		return identityReplaced, nil
	}
	if _, status, _ := focusedLogTarget(after, container); status == nil || runIdentity(*status) != before {
		return identityChanged, after
	}
	return identityVerified, after
}

// readSelectedRun collects the selected execution's log and confirms the
// execution, for a request already bound to pod. When the run changed
// during an attempt, everything it read is discarded; the read is retried
// once if that attempt made a single request and Kubernetes still offers
// the same execution. ev is the evidence of the attempt that stands.
func (srv *server) readSelectedRun(ctx context.Context, pods podGetter, evidence func(*corev1.Pod) kubernetesEvidence,
	pod *corev1.Pod, req localLogRequest, q *logRequester) (localLogRead, kubernetesEvidence) {
	_, status, _ := focusedLogTarget(pod, req.container)
	for retried := false; ; retried = true {
		before := runIdentity(*status)
		ev := evidence(pod)
		read := localLogRead{container: req.container, containerID: req.containerID, recency: investigation.RecencyCurrent}
		if req.previous {
			read.recency = investigation.RecencyPrevious
		}
		used := q.requests
		segments, cov, err := q.collectRunLog(ctx, req.container, req.previous)
		read.collectedAt = time.Now().UTC()
		read.outcome = logReadOutcome(err, req.containerID)
		var after *corev1.Pod
		if err == nil {
			cov.Identity, after = checkRun(ctx, pods, pod, req.container, before)
		}
		cov.Requests, cov.Bytes, cov.Retried = q.requests, q.bytes, retried
		if cov.Identity == identityVerified {
			read.segments = segments
			cov.date(segments, runStart(status, req.containerID))
		} else if err == nil {
			// Nothing about the discarded content is kept, only why.
			read.outcome = investigation.ReadUnattributed
			cov = logCoverage{Requests: cov.Requests, Bytes: cov.Bytes, Retried: retried, Identity: cov.Identity}
		}
		read.coverage = &cov
		if cov.Identity != identityChanged || retried || q.requests-used != 1 {
			return read, ev
		}
		_, latest, _ := focusedLogTarget(after, req.container)
		previous, err := resolveExecution(latest, req.run(), req.containerID)
		if err != nil {
			return read, ev // the selected execution is gone
		}
		pod, status, req.previous = after, latest, previous
	}
}

var (
	errRunChanged     = errors.New("the selected run changed during collection")
	errRunUnconfirmed = errors.New("the selected run could not be confirmed after collection")
)

// readEvidenceLog collects the log of the run that status describes, for an
// excerpt that may be sent to an AI provider, and confirms that the run did
// not change meanwhile. Unlike readSelectedRun it never reads again: the
// evidence names the run it is from, and the operator can preview once more.
func (srv *server) readEvidenceLog(ctx context.Context, client kubernetes.Interface, pod *corev1.Pod, status *corev1.ContainerStatus, previous bool) (localLogRead, error) {
	q := &logRequester{read: func(ctx context.Context, opts *corev1.PodLogOptions) ([]byte, error) {
		return srv.readContainerLog(ctx, client, pod.Namespace, pod.Name, opts)
	}}
	before := runIdentity(*status)
	segments, cov, err := q.collectRunLog(ctx, status.Name, previous)
	if err != nil {
		return localLogRead{}, err
	}
	switch cov.Identity, _ = checkRun(ctx, client.CoreV1().Pods(pod.Namespace), pod, status.Name, before); cov.Identity {
	case identityVerified:
	case identityUnknown:
		return localLogRead{}, errRunUnconfirmed
	default:
		return localLogRead{}, errRunChanged
	}
	return localLogRead{container: status.Name, containerID: loggedContainerID(status, previous), segments: segments,
		coverage: &cov, collectedAt: time.Now()}, nil
}

func (r localLogRequest) run() string {
	if r.previous {
		return "previous"
	}
	return "current"
}

// runStart is when Kubernetes reports the execution started; zero when unknown.
func runStart(status *corev1.ContainerStatus, containerID string) time.Time {
	if r := status.State.Running; r != nil && status.ContainerID == containerID {
		return r.StartedAt.Time
	}
	for _, t := range []*corev1.ContainerStateTerminated{status.State.Terminated, status.LastTerminationState.Terminated} {
		if t != nil && t.ContainerID == containerID {
			return t.StartedAt.Time
		}
	}
	return time.Time{}
}
