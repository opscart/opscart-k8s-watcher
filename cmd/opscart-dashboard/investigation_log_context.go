package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// What the pod's specification and status say about one container log: which
// requests in it are the kubelet's own, and whether the container defines an
// environment variable the application reports missing. Both come from the pod
// already read. Names are compared here; no variable's value, Secret or
// ConfigMap is read.

const (
	defaultMetricsPath   = "/metrics"
	maxEnvironmentChecks = 8
)

// logContext describes read to the log reader.
func logContext(ev kubernetesEvidence, read localLogRead, target investigation.Target, id string) logsignal.Read {
	r := logsignal.Read{Login: operationalLogin, Target: target, Evidence: id, CollectedAt: read.collectedAt, Truncated: read.truncated,
		Ending: runEnding(ev, read), PodIP: ev.pod.Status.PodIP, MetricsPath: defaultMetricsPath}
	if path := ev.pod.Annotations["prometheus.io/path"]; strings.HasPrefix(path, "/") {
		r.MetricsPath, _, _ = strings.Cut(path, "?")
	}
	c := focusSpec(ev.pod, read.container)
	if c == nil {
		return r
	}
	r.Startup = startupState(ev, read, c)
	for _, p := range []struct {
		kind  string
		probe *corev1.Probe
	}{{investigation.ProbeLiveness, c.LivenessProbe}, {investigation.ProbeReadiness, c.ReadinessProbe},
		{investigation.ProbeStartup, c.StartupProbe}} {
		if p.probe == nil || p.probe.HTTPGet == nil {
			continue
		}
		if path := probeDetail(p.kind, p.probe).Path; path != "" {
			r.Probes = append(r.Probes, logsignal.Probe{Kind: p.kind, Path: path, Port: probePort(c, p.probe.HTTPGet),
				Host: probeHost(p.probe.HTTPGet), CustomAgent: setsAgent(p.probe.HTTPGet)})
		}
	}
	return r
}

// startupState is whether Kubernetes shows that the run read completed
// startup. For the current run it is status.started, which a startup probe
// decides, or status.ready, which a startup or readiness probe decides;
// without the probe either is true from the start and says nothing. An ended
// run did not complete it when the kubelet stopped it for its startup probe or
// still saw that probe fail as it ended.
// The status of a later run is never read for it.
func startupState(ev kubernetesEvidence, read localLogRead, c *corev1.Container) logsignal.StartupState {
	_, status, found := focusedLogTarget(ev.pod, read.container)
	if !found || status == nil || read.containerID == "" {
		return logsignal.StartupUnknown
	}
	if status.State.Running != nil && status.ContainerID == read.containerID {
		switch {
		case status.Ready && (c.ReadinessProbe != nil || c.StartupProbe != nil), c.StartupProbe != nil && status.Started != nil && *status.Started:
			return logsignal.StartupComplete
		case c.StartupProbe != nil && status.Started != nil:
			return logsignal.StartupIncomplete
		}
		return logsignal.StartupUnknown
	}
	for _, ended := range []*corev1.ContainerStateTerminated{status.State.Terminated, status.LastTerminationState.Terminated} {
		if ended != nil && ended.ContainerID == read.containerID &&
			(killedInRun(ev, read.container, ended, investigation.ProbeStartup) || endedStarting(ev, c, ended)) {
			return logsignal.StartupIncomplete
		}
	}
	return logsignal.StartupUnknown
}

// endedStarting reports a kubelet event that c's startup probe failed in the
// last probe period before the run ended. The kubelet stops probing startup
// once the probe succeeds, so a failure that late means it had not.
func endedStarting(ev kubernetesEvidence, c *corev1.Container, ended *corev1.ContainerStateTerminated) bool {
	if c.StartupProbe == nil {
		return false
	}
	const skew = 5 * time.Second
	between := time.Duration(max(c.StartupProbe.PeriodSeconds, 1)+max(c.StartupProbe.TimeoutSeconds, 1)) * time.Second
	return slices.ContainsFunc(ev.events, func(e corev1.Event) bool {
		at, known := eventOccurrence(&e)
		return known && e.Reason == "Unhealthy" && kubeletReported(&e) && aboutPod(&e, ev.pod) && eventContainerName(&e, ev.pod) == c.Name &&
			strings.HasPrefix(strings.ToLower(e.Message), "startup probe") && !at.Before(ended.StartedAt.Time) &&
			!at.Before(ended.FinishedAt.Add(-between-skew)) && !at.After(ended.FinishedAt.Add(skew))
	})
}

// probePort is the number of a probe's port, empty when its name is not one of c's.
func probePort(c *corev1.Container, h *corev1.HTTPGetAction) string {
	if n := h.Port.IntValue(); n > 0 {
		return strconv.Itoa(n)
	}
	for _, p := range c.Ports {
		if p.Name == h.Port.StrVal {
			return strconv.Itoa(int(p.ContainerPort))
		}
	}
	return ""
}

// setsAgent reports that a probe's headers replace the kubelet's User-Agent.
// The configured value is not read.
func setsAgent(h *corev1.HTTPGetAction) bool {
	return slices.ContainsFunc(h.HTTPHeaders, func(x corev1.HTTPHeader) bool { return strings.EqualFold(x.Name, "User-Agent") })
}

// probeHost is the Host a probe is configured to send. No other header's
// value is read, and this one is only compared.
func probeHost(h *corev1.HTTPGetAction) string {
	for _, header := range h.HTTPHeaders {
		if strings.EqualFold(header.Name, "Host") {
			host, _, _ := strings.Cut(header.Value, ":")
			return host
		}
	}
	return h.Host
}

// environmentChecks compares each environment variable that failures say is
// missing with the specification of the container that reported it.
func environmentChecks(ev kubernetesEvidence, failures []investigation.Observation) []investigation.Observation {
	var out []investigation.Observation
	var seen []string
	for _, f := range failures {
		key := f.Detail.Key
		if f.Code != investigation.CodeApplicationFailure || key == "" || slices.Contains(seen, key) {
			continue
		}
		seen = append(seen, key)
		c := focusSpec(ev.pod, f.Target.Container)
		if c == nil {
			continue
		}
		t := f.Target
		t.Run, t.Recency = investigation.Run{}, investigation.RecencyUnknown // the specification is every run's
		for _, d := range environmentSources(c, key) {
			if len(out) == maxEnvironmentChecks {
				return out
			}
			d.Key = key
			out = append(out, investigation.Observation{ID: "env." + strconv.Itoa(len(out)+1), Code: investigation.CodeEnvironmentKey,
				Source: investigation.SourceConfig, Strength: investigation.StrengthObserved, Target: t,
				CollectedAt: ev.collectedAt, Support: []string{"pod-spec"}, Detail: d})
		}
	}
	return out
}

// environmentSources says whether c defines key: with an env entry, possibly
// through an optional reference or an envFrom source, or not at all.
func environmentSources(c *corev1.Container, key string) []investigation.Detail {
	var out []investigation.Detail
	possible := func(kind, name string) {
		if nameToken.MatchString(name) {
			out = append(out, investigation.Detail{Reason: investigation.EnvironmentPossibleSource,
				Resource: investigation.Ref{Kind: kind, Name: name}})
		} else {
			out = append(out, investigation.Detail{Reason: investigation.EnvironmentSet}) // unknown source: claim nothing
		}
	}
	for _, e := range c.Env {
		if e.Name != key {
			continue
		}
		from := cmp.Or(e.ValueFrom, &corev1.EnvVarSource{})
		switch cm, secret := from.ConfigMapKeyRef, from.SecretKeyRef; {
		case cm != nil && cm.Optional != nil && *cm.Optional:
			possible("ConfigMap", cm.Name)
		case secret != nil && secret.Optional != nil && *secret.Optional:
			possible("Secret", secret.Name)
		default:
			return []investigation.Detail{{Reason: investigation.EnvironmentSet}}
		}
	}
	for _, from := range c.EnvFrom {
		if !strings.HasPrefix(key, from.Prefix) {
			continue
		}
		switch {
		case from.ConfigMapRef != nil:
			possible("ConfigMap", from.ConfigMapRef.Name)
		case from.SecretRef != nil:
			possible("Secret", from.SecretRef.Name)
		}
	}
	if len(out) == 0 {
		out = append(out, investigation.Detail{Reason: investigation.EnvironmentNotSet})
	}
	return out
}
