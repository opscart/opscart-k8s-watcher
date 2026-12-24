package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	corev1 "k8s.io/api/core/v1"
)

// Container runs as the Evidence page offers them for reading. A run is
// named current or previous as Kubernetes reports it now, but an execution
// is identified by its container ID: the run that is "current" when the page
// loads becomes "previous" once the kubelet restarts the container. The log
// viewer and the local analysis bind a read to the execution, and read it
// under whichever name Kubernetes reports for it at read time; they never
// read another execution in its place.

// containerRun is one readable execution of a container.
type containerRun struct {
	Run         string // current or previous, as Kubernetes reports it now
	ContainerID string // the execution; compared, never shown or put in a URL
	Token       string // opaque reference to the execution, for the log viewer
	Label       string // what the operator sees: run, and when it ran or ended
}

// containerRuns lists a container's readable executions, previous first, as
// selectedRun defines them.
func containerRuns(podUID string, status *corev1.ContainerStatus) []containerRun {
	var out []containerRun
	for _, previous := range []bool{true, false} {
		id, err := selectedRun(status, previous)
		if err != nil {
			continue
		}
		run := containerRun{Run: "current", ContainerID: id, Token: executionToken(podUID, id)}
		if previous {
			run.Run = "previous"
		}
		run.Label = runLabel(status, previous)
		out = append(out, run)
	}
	return out
}

// preferredRun is the run whose log best investigates the container's
// latest failure, among those Kubernetes can return: a run that has just
// ended, else a running run that is not ready, else the previous run of a
// restarted container, else the running one. It is "" when the container
// has no readable run.
func preferredRun(status *corev1.ContainerStatus) string {
	_, currentErr := selectedRun(status, false)
	_, previousErr := selectedRun(status, true)
	switch {
	case currentErr == nil && status.State.Terminated != nil:
		return "current" // the latest execution, and it has ended
	case currentErr == nil && !status.Ready:
		return "current" // running now and failing readiness
	case previousErr == nil:
		return "previous"
	case currentErr == nil:
		return "current"
	}
	return ""
}

// resolveExecution finds the execution containerID among the container's
// runs as Kubernetes reports them now. Executions only move forward: the
// selected current run may since have become the previous run, never the
// reverse. Any other change means the selected execution is gone.
func resolveExecution(status *corev1.ContainerStatus, run, containerID string) (previous bool, err error) {
	if run != "previous" {
		if id, err := selectedRun(status, false); err == nil && id == containerID {
			return false, nil
		}
	}
	if id, err := selectedRun(status, true); err == nil && id == containerID {
		return true, nil
	}
	return false, errLocalRunChanged
}

// executionToken is an opaque, stable reference to one execution of one
// pod, so the log viewer can bind a read to it without a runtime identifier
// in a URL.
func executionToken(podUID, containerID string) string {
	sum := sha256.Sum256([]byte(podUID + "\x00" + containerID))
	return hex.EncodeToString(sum[:8])
}

// runLabel names a run with when it ran or ended, as Kubernetes reports it.
func runLabel(status *corev1.ContainerStatus, previous bool) string {
	if previous {
		if t := status.LastTerminationState.Terminated; t != nil {
			return "Previous run · " + endedLabel(t)
		}
		return "Previous run"
	}
	switch st := status.State; {
	case st.Running != nil && !st.Running.StartedAt.IsZero():
		return "Current run · running since " + observationTime(st.Running.StartedAt.Time)
	case st.Terminated != nil:
		return "Current run · " + endedLabel(st.Terminated)
	}
	return "Current run"
}

func endedLabel(t *corev1.ContainerStateTerminated) string {
	if t.FinishedAt.IsZero() {
		return fmt.Sprintf("exited with code %d", t.ExitCode)
	}
	return fmt.Sprintf("exited %s with code %d", observationTime(t.FinishedAt.Time), t.ExitCode)
}
