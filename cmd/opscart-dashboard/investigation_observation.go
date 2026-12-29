package main

import (
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// containerObservation is the focus container's current state on a live
// workload Evidence page. It is derived only from the pod the page already
// read; nothing here issues a Kubernetes request. Empty strings mean "not
// reported" and are rendered as such, never as false or zero.
type containerObservation struct {
	PodPhase       string
	Container      string
	InitContainer  bool
	StatusReported bool // the pod status has an entry for Container

	State            string // Running, Waiting or Terminated; empty when not reported
	StartedAt        string // Running: when the current run started
	WaitingReason    string
	TerminatedReason string
	TerminatedExit   string
	TerminatedAt     string
	Ready            string // Yes or No; empty when not reported
	Restarts         int32

	// The previous run's termination, from lastState. It may describe an
	// OOMKilled or Error run while the container now waits to restart.
	LastTermination   string
	LastTerminationAt string
	LastExit          string // its exit code
}

// containerSpecView is the focus container's configured requests,
// limits and probes, read from the same pod spec.
type containerSpecView struct {
	CPURequest, CPULimit       string
	MemoryRequest, MemoryLimit string
	Probes                     []probeView
}

type probeView struct {
	Kind    string // Readiness, Liveness or Startup
	Handler string // empty when the probe is not configured
	Timing  string
}

const observationTimeLayout = "2006-01-02 15:04:05 UTC"

func observationTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(observationTimeLayout)
}

// buildInvestigationObservation describes container (an init or application
// container of pod). A container without a status entry keeps every state
// field empty.
func buildInvestigationObservation(pod *corev1.Pod, container string) *containerObservation {
	obs := &containerObservation{PodPhase: string(pod.Status.Phase), Container: container}
	status := containerStatusNamed(pod.Status.InitContainerStatuses, container)
	obs.InitContainer = status != nil || isInitContainer(pod, container)
	if status == nil {
		status = containerStatusNamed(pod.Status.ContainerStatuses, container)
	}
	if status == nil {
		return obs
	}
	obs.StatusReported = true
	obs.Restarts = status.RestartCount
	obs.Ready = "No"
	if status.Ready {
		obs.Ready = "Yes"
	}
	switch state := status.State; {
	case state.Running != nil:
		obs.State = "Running"
		obs.StartedAt = observationTime(state.Running.StartedAt.Time)
	case state.Waiting != nil:
		obs.State = "Waiting"
		obs.WaitingReason = state.Waiting.Reason
	case state.Terminated != nil:
		obs.State = "Terminated"
		obs.TerminatedReason = state.Terminated.Reason
		obs.TerminatedExit = fmt.Sprintf("%d", state.Terminated.ExitCode)
		obs.TerminatedAt = observationTime(state.Terminated.FinishedAt.Time)
	}
	if last := status.LastTerminationState.Terminated; last != nil {
		obs.LastTermination = terminationLabel(last.Reason, last.ExitCode)
		obs.LastTerminationAt = observationTime(last.FinishedAt.Time)
		obs.LastExit = fmt.Sprintf("%d", last.ExitCode)
	}
	return obs
}

func isInitContainer(pod *corev1.Pod, name string) bool {
	for _, c := range pod.Spec.InitContainers {
		if c.Name == name {
			return true
		}
	}
	return false
}

func terminationLabel(reason string, exitCode int32) string {
	if reason == "" {
		reason = "Terminated"
	}
	return fmt.Sprintf("%s · exit code %d", reason, exitCode)
}

// ReadyLabel is the readiness badge text for the observation panel.
func (o *containerObservation) ReadyLabel() string {
	switch o.Ready {
	case "Yes":
		return "Ready"
	case "No":
		return "Not ready"
	default:
		return "Readiness not reported"
	}
}

// Headline states the current Kubernetes-level situation of the focus
// container. It describes the observed state only, never a cause.
func (o *containerObservation) Headline() string {
	switch {
	case !o.StatusReported:
		return "Container status is not reported"
	case o.WaitingReason == "CrashLoopBackOff":
		return "Kubernetes is delaying the next restart"
	case o.WaitingReason == "ImagePullBackOff" || o.WaitingReason == "ErrImagePull":
		return "Kubernetes cannot pull the container image"
	case o.State == "Waiting" && o.WaitingReason != "":
		return "Container is waiting: " + o.WaitingReason
	case o.State == "Waiting":
		return "Container is waiting"
	case o.State == "Running" && o.Ready == "No":
		return "Container is running but not ready"
	case o.State == "Running":
		return "Container is running and ready"
	case o.State == "Terminated":
		return "Container has terminated"
	default:
		return "Container state is not reported"
	}
}

// Facts are deterministic sentences built from the observation: the current
// state and how the previous run ended. They add no inferred cause, and leave
// phase, readiness and restart counts to the observation rows.
func (o *containerObservation) Facts() []string {
	name := o.Container
	if !o.StatusReported {
		return []string{fmt.Sprintf("Kubernetes reports no status for container %s, so its state, readiness and restarts are unknown.", name)}
	}
	var facts []string
	switch o.State {
	case "Waiting":
		if o.WaitingReason != "" {
			facts = append(facts, fmt.Sprintf("Container %s is waiting (%s).", name, o.WaitingReason))
		} else {
			facts = append(facts, fmt.Sprintf("Container %s is waiting; Kubernetes reports no reason.", name))
		}
	case "Running":
		ready := "ready"
		if o.Ready == "No" {
			ready = "not ready"
		}
		facts = append(facts, fmt.Sprintf("Container %s is running and %s.", name, ready))
	case "Terminated":
		facts = append(facts, fmt.Sprintf("Container %s terminated with %s.", name, terminationLabelFrom(o.TerminatedReason, o.TerminatedExit)))
	default:
		facts = append(facts, fmt.Sprintf("Kubernetes reports no current state for container %s.", name))
	}
	switch {
	case o.LastTermination != "" && o.LastTerminationAt != "":
		facts = append(facts, fmt.Sprintf("Its previous run ended with %s at %s.", o.LastTermination, o.LastTerminationAt))
	case o.LastTermination != "":
		facts = append(facts, fmt.Sprintf("Its previous run ended with %s.", o.LastTermination))
	case o.Restarts == 0:
		facts = append(facts, "No previous run is reported for this container.")
	}
	return facts
}

func terminationLabelFrom(reason, exit string) string {
	if reason == "" {
		reason = "Terminated"
	}
	if exit == "" {
		return reason
	}
	return reason + " · exit code " + exit
}

// buildInvestigationContainerSpec reads container's resources and probes from
// the pod spec. Absent values are "Not set": the spec states them directly.
func buildInvestigationContainerSpec(pod *corev1.Pod, container string) *containerSpecView {
	var target *corev1.Container
	for _, list := range [][]corev1.Container{pod.Spec.InitContainers, pod.Spec.Containers} {
		for i := range list {
			if list[i].Name == container {
				target = &list[i]
			}
		}
	}
	if target == nil {
		return nil
	}
	quantity := func(list corev1.ResourceList, name corev1.ResourceName) string {
		if q, ok := list[name]; ok {
			return q.String()
		}
		return "Not set"
	}
	return &containerSpecView{
		CPURequest:    quantity(target.Resources.Requests, corev1.ResourceCPU),
		CPULimit:      quantity(target.Resources.Limits, corev1.ResourceCPU),
		MemoryRequest: quantity(target.Resources.Requests, corev1.ResourceMemory),
		MemoryLimit:   quantity(target.Resources.Limits, corev1.ResourceMemory),
		Probes: []probeView{
			describeProbe("Readiness", target.ReadinessProbe),
			describeProbe("Liveness", target.LivenessProbe),
			describeProbe("Startup", target.StartupProbe),
		},
	}
}

// describeProbe summarizes a probe handler and its timing. An exec probe's
// command is not shown: commands can carry credentials, and the configured
// handler type is enough to compare with a probe event.
func describeProbe(kind string, probe *corev1.Probe) probeView {
	out := probeView{Kind: kind}
	if probe == nil {
		return out
	}
	switch h := probe.ProbeHandler; {
	case h.HTTPGet != nil:
		scheme := string(h.HTTPGet.Scheme)
		if scheme == "" {
			scheme = "HTTP"
		}
		path := h.HTTPGet.Path
		if path == "" {
			path = "/"
		}
		out.Handler = fmt.Sprintf("%s GET %s on port %s", scheme, path, h.HTTPGet.Port.String())
	case h.TCPSocket != nil:
		out.Handler = "TCP connection on port " + h.TCPSocket.Port.String()
	case h.GRPC != nil:
		out.Handler = fmt.Sprintf("gRPC health check on port %d", h.GRPC.Port)
	case h.Exec != nil:
		out.Handler = "Exec command (not shown)"
	default:
		out.Handler = "Handler not reported"
	}
	var timing []string
	if probe.InitialDelaySeconds > 0 {
		timing = append(timing, fmt.Sprintf("initial delay %ds", probe.InitialDelaySeconds))
	}
	if probe.PeriodSeconds > 0 {
		timing = append(timing, fmt.Sprintf("period %ds", probe.PeriodSeconds))
	}
	if probe.TimeoutSeconds > 0 {
		timing = append(timing, fmt.Sprintf("timeout %ds", probe.TimeoutSeconds))
	}
	if probe.FailureThreshold > 0 {
		timing = append(timing, fmt.Sprintf("failure threshold %d", probe.FailureThreshold))
	}
	out.Timing = strings.Join(timing, " · ")
	return out
}
