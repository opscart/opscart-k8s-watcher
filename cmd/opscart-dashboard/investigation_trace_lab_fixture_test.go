package main

import (
	"context"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// A production-shaped, synthetic reproduction of the live trace-lab report:
// a standalone pod without probes whose Python entrypoint exits 1 on every
// run, observed by Kubernetes between two runs (the latest run Terminated,
// an older one as lastState) and then waiting in CrashLoopBackOff. The
// container runtime has already removed the older run, so the kubelet
// answers a previous-run read with its own error text in a successful
// response. Names, IDs and log lines are synthetic.

const (
	traceLabName = "trace-lab-1796224596"
	traceLabNS   = "opscart-ai-lab"
	traceLabUID  = "uid-trace-live"
	// traceCredential is planted in the traceback's source line, as the lab
	// plants a credential-shaped assignment in a code comment.
	traceCredential = "TEST-SENTINEL"
)

var (
	traceOlderRun  = "docker://f51e577a1b2c" + strings.Repeat("0", 52) // removed by the runtime
	traceLatestRun = "docker://b969453de883" + strings.Repeat("0", 52) // the latest failed run
	traceNextRun   = "docker://c0ffee000001" + strings.Repeat("0", 52) // the run after it
	traceAfterRun  = "docker://c0ffee000002" + strings.Repeat("0", 52)
)

// traceLabTraceback is the latest run's whole log, five stamped lines: the
// lab's check.py traceback as Python 3.11 and later print it, with the
// caret line under the failing expression.
func traceLabTraceback() []byte {
	return []byte(stamped(`Traceback (most recent call last):`,
		`  File "/tmp/check.py", line 3, in <module>`,
		`    result = prefix + required_value  # password=`+traceCredential,
		`             ~~~~~~~^~~~~~~~~~~~~~~~`,
		`TypeError: can only concatenate str (not "NoneType") to str`))
}

// traceLabState names the moments the pod is observed in.
type traceLabState string

const (
	traceTerminated traceLabState = "terminated" // latest run just ended; older run as lastState
	traceWaiting    traceLabState = "waiting"    // backing off; latest run as lastState
	traceRunning    traceLabState = "running"    // the next run started; latest run as lastState
	traceRestarted  traceLabState = "restarted"  // two more runs: the latest run is gone from status
)

func traceLabPod(now time.Time, state traceLabState) *corev1.Pod {
	pod := fixturePod(traceLabNS, traceLabName, traceLabUID, nil, corev1.Container{Name: "trace", Image: "python:3.12-slim"})
	pod.CreationTimestamp = metav1.NewTime(now.Add(-17 * 24 * time.Hour))
	pod.Status.Phase = corev1.PodRunning
	ended := func(id string, finished time.Duration) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, ContainerID: id,
			StartedAt: metav1.NewTime(now.Add(-finished - time.Second)), FinishedAt: metav1.NewTime(now.Add(-finished))}
	}
	status := corev1.ContainerStatus{Name: "trace", Image: "python:3.12-slim", RestartCount: 4990}
	switch state {
	case traceTerminated:
		status.ContainerID = traceLatestRun
		status.State.Terminated = ended(traceLatestRun, 5*time.Second)
		status.LastTerminationState.Terminated = ended(traceOlderRun, 5*time.Minute+5*time.Second)
	case traceWaiting:
		status.State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff",
			Message: "back-off 5m0s restarting failed container=trace pod=" + traceLabName + "_" + traceLabNS + "(" + traceLabUID + ")"}
		status.LastTerminationState.Terminated = ended(traceLatestRun, 5*time.Second)
	case traceRunning:
		status.RestartCount, status.ContainerID = 4991, traceNextRun
		status.State.Running = &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now)}
		status.Ready = true // no readiness probe: a running container is ready
		status.LastTerminationState.Terminated = ended(traceLatestRun, 5*time.Second)
	case traceRestarted:
		status.RestartCount, status.ContainerID = 4992, traceAfterRun
		status.State.Running = &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now)}
		status.Ready = true
		status.LastTerminationState.Terminated = ended(traceNextRun, time.Second)
	}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{status}
	return pod
}

// traceLabEvents are the pod's only events: BackOff and Pulled.
func traceLabEvents(pod *corev1.Pod) []corev1.Event {
	events := []corev1.Event{
		podEventFor(pod, "ev-trace-backoff", corev1.EventTypeWarning, "BackOff", "kubelet", "spec.containers{trace}",
			"Back-off restarting failed container trace in pod "+traceLabName+"_"+traceLabNS+"("+traceLabUID+")", 4900, 5*time.Second),
		podEventFor(pod, "ev-trace-pulled", corev1.EventTypeNormal, "Pulled", "kubelet", "spec.containers{trace}",
			`Container image "python:3.12-slim" already present on machine`, 4990, 6*time.Second),
	}
	for i := range events {
		events[i].Name = string(events[i].UID)
	}
	return events
}

// kubeletLogReader serves log reads as the kubelet does, from the pod
// status the fake cluster holds at read time (read without recording an
// API action): a previous read is the lastState run; a current read is the
// running run, else the terminated one, else, while the container waits,
// the lastState run again. A run without a retained log is answered with
// the kubelet's error text in a successful response.
func kubeletLogReader(logs map[string][]byte, count func(previous bool)) podLogReaderFunc {
	return func(_ context.Context, client kubernetes.Interface, namespace, name string, opts *corev1.PodLogOptions) ([]byte, error) {
		if count != nil {
			count(opts.Previous)
		}
		obj, err := client.(*fake.Clientset).Tracker().Get(corev1.SchemeGroupVersion.WithResource("pods"), namespace, name)
		if err != nil {
			return nil, err
		}
		pod := obj.(*corev1.Pod)
		_, status, _ := focusedLogTarget(pod, opts.Container)
		if status == nil {
			return nil, apierrors.NewBadRequest("container " + opts.Container + " is not valid")
		}
		last := status.LastTerminationState.Terminated
		id := ""
		switch st := status.State; {
		case opts.Previous:
			if last == nil || last.ContainerID == "" {
				return nil, apierrors.NewBadRequest(`previous terminated container "` + opts.Container + `" not found`)
			}
			id = last.ContainerID
		case st.Running != nil:
			id = status.ContainerID
		case st.Terminated != nil && st.Terminated.ContainerID != "":
			id = st.Terminated.ContainerID
		case last != nil && last.ContainerID != "":
			id = last.ContainerID
		default:
			return nil, apierrors.NewBadRequest("container " + opts.Container + " is waiting to start")
		}
		if data, ok := logs[id]; ok {
			return data, nil
		}
		return []byte("unable to retrieve container logs for " + id), nil
	}
}
