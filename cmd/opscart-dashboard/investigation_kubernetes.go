package main

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// Local Kubernetes diagnosis of one pod from evidence the caller has already
// read: the pod, its events, the dashboard's claim lookups and optionally its
// node. It reads nothing itself, consults no AI or log setting, reads no
// Secret or ConfigMap content: each observation holds fixed reasons, bounded
// tokens and, for a container or volume Kubernetes cannot start, its message
// sanitized for this request's view only (investigation.KubeMessage). Nothing in the dashboard calls it
// automatically. pkg/investigation decides what the observations mean.

// kubernetesEvidence is what one investigation read about one pod. Events
// are those whose involved object is the pod; eventsErr records a failed
// event list. Claims are investigationVolumeEvidence items.
type kubernetesEvidence struct {
	pod         *corev1.Pod
	events      []corev1.Event
	eventsErr   error
	claims      []aianalysis.EvidenceItem
	node        *corev1.Node
	collectedAt time.Time
}

// kubernetesDiagnosis is the Case built from the evidence and the engine's
// Result. Matched is false when no family applies. Omitted counts
// observations dropped to keep the Case within its bounds.
type kubernetesDiagnosis struct {
	Case    investigation.Case
	Matched bool
	Result  investigation.Result
	Omitted int
}

const maxKubernetesObservations = 64

// diagnoseKubernetesPod builds the Case for subject from ev and diagnoses it
// with every Kubernetes family.
func diagnoseKubernetesPod(subject investigation.Target, ev kubernetesEvidence, now time.Time) (kubernetesDiagnosis, error) {
	b := newCaseBuilder("local-kubernetes", subject, ev, now, maxKubernetesObservations)
	d := kubernetesDiagnosis{Case: b.c, Omitted: b.omitted}
	r, matched, err := investigation.DiagnoseKubernetes(b.c)
	if err != nil {
		return d, err
	}
	d.Matched, d.Result = matched, r
	return d, nil
}

// newCaseBuilder derives the Kubernetes observations of ev, at most limit.
func newCaseBuilder(id string, subject investigation.Target, ev kubernetesEvidence, now time.Time, limit int) *caseBuilder {
	b := &caseBuilder{subject: subject, ev: ev, now: now, limit: limit, messages: logsignal.NewSanitizer(),
		c: investigation.Case{ID: id, Target: subject, CapturedAt: ev.collectedAt, AssessedAt: now}}
	b.status()
	b.spec()
	b.claims()
	b.nodeConditions()
	b.events()
	return b
}

type caseBuilder struct {
	subject  investigation.Target
	ev       kubernetesEvidence
	now      time.Time
	c        investigation.Case
	counts   map[string]int
	omitted  int
	messages *logsignal.Sanitizer // of the messages Kubernetes reports
	limit    int                  // observation bound; zero is maxKubernetesObservations
}

// add numbers an observation by its source, collected now.
func (b *caseBuilder) add(prefix, source string, o investigation.Observation) {
	if limit := cmp.Or(b.limit, maxKubernetesObservations); len(b.c.Evidence) >= limit {
		b.omitted++
		return
	}
	if b.counts == nil {
		b.counts = map[string]int{}
	}
	b.counts[prefix]++
	o.ID = prefix + "." + strconv.Itoa(b.counts[prefix])
	o.Support = []string{source}
	o.Strength = investigation.StrengthObserved
	o.CollectedAt = b.ev.collectedAt
	o.EvidenceAt = b.bounded(o.EvidenceAt)
	b.c.Evidence = append(b.c.Evidence, o)
}

// bounded drops a time after collection: clock skew must not fail the case.
func (b *caseBuilder) bounded(t time.Time) time.Time {
	if t.After(b.ev.collectedAt) || t.After(b.now) {
		return time.Time{}
	}
	return t
}

func (b *caseBuilder) target(container string, recency investigation.Recency) investigation.Target {
	t := b.subject
	t.PodName, t.PodUID, t.Container, t.Recency = b.ev.pod.Name, string(b.ev.pod.UID), container, recency
	return t
}

func (b *caseBuilder) status() {
	pod := b.ev.pod
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
			b.add("status", "pod-status", investigation.Observation{Code: investigation.CodePodUnscheduled,
				Source: investigation.SourcePodStatus, Target: b.target("", ""),
				Detail: investigation.Detail{Reason: kubeReason(cond.Reason)}})
		}
	}
	if pod.Status.Reason == "Evicted" {
		b.add("status", "pod-status", investigation.Observation{Code: investigation.CodePodEvicted,
			Source: investigation.SourcePodStatus, Target: b.target("", ""),
			Detail: investigation.Detail{Reason: evictionResource(pod.Status.Message)}})
	}
	for _, s := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		b.containerStatus(s)
	}
}

func (b *caseBuilder) containerStatus(s corev1.ContainerStatus) {
	restarts := int(max(s.RestartCount, 0))
	current := b.target(s.Name, investigation.RecencyCurrent)
	current.Run = investigation.Run{Restarts: restarts, RestartsKnown: true}
	obs := investigation.Observation{Source: investigation.SourcePodStatus, Target: current}
	switch st := s.State; {
	case st.Waiting != nil:
		obs.Code, obs.Detail.Reason = investigation.CodeContainerWaiting, kubeReason(st.Waiting.Reason)
		// A message about a Secret, ConfigMap or key is read for its names
		// alone (missingConfiguration), whether or not they are accepted.
		if m := st.Waiting.Message; startWaiting[st.Waiting.Reason] && !missingKey.MatchString(m) && !missingObject.MatchString(m) {
			obs.Detail.Message = b.messages.Explain(st.Waiting.Message)
		}
		b.add("status", "pod-status", obs)
		if st.Waiting.Reason == "CreateContainerConfigError" {
			if d, ok := missingConfiguration(st.Waiting.Message); ok {
				b.add("status", "pod-status", investigation.Observation{Code: investigation.CodeConfigMissing,
					Source: investigation.SourcePodStatus, Target: current, Detail: d})
			}
		}
	case st.Running != nil:
		obs.Code = investigation.CodeRunningUnready
		if s.Ready {
			obs.Code = investigation.CodeRunningReady
		}
		obs.Target.Run.ContainerID = runID(s.ContainerID)
		obs.Target.Run.StartedAt = b.bounded(st.Running.StartedAt.Time)
		b.add("status", "pod-status", obs)
	case st.Terminated != nil:
		b.terminated(s.Name, investigation.RecencyCurrent, st.Terminated, restarts)
	}
	if last := s.LastTerminationState.Terminated; last != nil {
		b.terminated(s.Name, investigation.RecencyPrevious, last, -1)
	}
}

// terminated records how a run ended; restarts is the current restart count,
// or -1 for an earlier run.
func (b *caseBuilder) terminated(name string, recency investigation.Recency, t *corev1.ContainerStateTerminated, restarts int) {
	target := b.target(name, recency)
	target.Run = investigation.Run{ContainerID: runID(t.ContainerID), StartedAt: b.bounded(t.StartedAt.Time)}
	if restarts >= 0 {
		target.Run.Restarts, target.Run.RestartsKnown = restarts, true
	}
	d := investigation.Detail{Reason: kubeReason(t.Reason), ExitCode: int(t.ExitCode), ExitCodeKnown: true}
	if t.Signal > 0 && t.Signal <= investigation.MaxSignal {
		d.Signal = int(t.Signal)
	}
	if t.Reason == "StartError" || t.Reason == "ContainerCannotRun" {
		// The runtime wrote this message; any other run's is the application's.
		d.Message = b.messages.Explain(t.Message)
	}
	b.add("status", "pod-status", investigation.Observation{Code: investigation.CodeContainerTerminated,
		Source: investigation.SourcePodStatus, Target: target, EvidenceAt: t.FinishedAt.Time, Detail: d})
}

// startWaiting are the waiting reasons whose message says why the container
// cannot be created or started.
var startWaiting = map[string]bool{"CreateContainerConfigError": true, "CreateContainerError": true, "RunContainerError": true,
	"InvalidImageName": true}

// runID keeps a container ID only when it is a bounded token.
func runID(id string) string {
	if len(id) > 128 || strings.ContainsAny(id, " \t\n") {
		return ""
	}
	return id
}

func (b *caseBuilder) spec() {
	pod := b.ev.pod
	if p := pod.Spec.RestartPolicy; p != "" {
		b.add("spec", "pod-spec", investigation.Observation{Code: investigation.CodeRestartPolicy,
			Source: investigation.SourceConfig, Target: b.target("", ""), Detail: investigation.Detail{Reason: string(p)}})
	}
	for _, ref := range pod.Spec.ImagePullSecrets {
		if nameToken.MatchString(ref.Name) {
			b.add("spec", "pod-spec", investigation.Observation{Code: investigation.CodePullSecretReferenced,
				Source: investigation.SourceConfig, Target: b.target("", ""),
				Detail: investigation.Detail{Resource: investigation.Ref{Kind: "Secret", Name: ref.Name}}})
		}
	}
	for _, c := range pod.Spec.InitContainers {
		b.add("spec", "pod-spec", investigation.Observation{Code: investigation.CodeInitContainer,
			Source: investigation.SourceConfig, Target: b.target(c.Name, "")})
	}
	for _, c := range slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers) {
		b.containerSpec(c)
	}
}

func (b *caseBuilder) containerSpec(c corev1.Container) {
	quantity := func(list corev1.ResourceList, name corev1.ResourceName) string {
		if q, ok := list[name]; ok {
			return q.String()
		}
		return ""
	}
	image := c.Image
	if !keyToken.MatchString(strings.NewReplacer("/", ".", ":", ".", "@", ".").Replace(image)) {
		image = ""
	}
	t := b.target(c.Name, "")
	b.add("spec", "pod-spec", investigation.Observation{Code: investigation.CodeContainerSpec,
		Source: investigation.SourceConfig, Target: t, Detail: investigation.Detail{Image: image,
			Resources: investigation.ResourceDetail{
				CPURequest: quantity(c.Resources.Requests, corev1.ResourceCPU), CPULimit: quantity(c.Resources.Limits, corev1.ResourceCPU),
				MemoryRequest: quantity(c.Resources.Requests, corev1.ResourceMemory), MemoryLimit: quantity(c.Resources.Limits, corev1.ResourceMemory)}}})
	for _, p := range []struct {
		kind  string
		probe *corev1.Probe
	}{{investigation.ProbeLiveness, c.LivenessProbe}, {investigation.ProbeReadiness, c.ReadinessProbe},
		{investigation.ProbeStartup, c.StartupProbe}} {
		if p.probe != nil {
			b.add("spec", "pod-spec", investigation.Observation{Code: investigation.CodeProbeConfigured,
				Source: investigation.SourceConfig, Target: t, Detail: probeDetail(p.kind, p.probe)})
		}
	}
}

// probeDetail is a probe's structured configuration. An exec probe's command
// and any HTTP headers are never read: they can carry credentials.
func probeDetail(kind string, p *corev1.Probe) investigation.Detail {
	d := investigation.Detail{Probe: investigation.ProbeDetail{Kind: kind, InitialDelay: int(max(p.InitialDelaySeconds, 0)),
		Period: int(max(p.PeriodSeconds, 0)), Timeout: int(max(p.TimeoutSeconds, 0)), Threshold: int(max(p.FailureThreshold, 0))}}
	switch h := p.ProbeHandler; {
	case h.HTTPGet != nil:
		d.Probe.Handler, d.Probe.Port = investigation.HandlerHTTP, portToken(h.HTTPGet.Port.String())
		path, _, _ := strings.Cut(h.HTTPGet.Path, "?")
		path, _, _ = strings.Cut(path, "#")
		if path == "" {
			path = "/"
		}
		if strings.HasPrefix(path, "/") && len(path) <= 253 && !strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r > '~' }) {
			d.Path = path
		}
	case h.TCPSocket != nil:
		d.Probe.Handler, d.Probe.Port = investigation.HandlerTCP, portToken(h.TCPSocket.Port.String())
	case h.GRPC != nil:
		d.Probe.Handler, d.Probe.Port = investigation.HandlerGRPC, strconv.Itoa(int(h.GRPC.Port))
	case h.Exec != nil:
		d.Probe.Handler = investigation.HandlerExec
	}
	return d
}

func portToken(port string) string {
	if keyToken.MatchString(port) {
		return port
	}
	return ""
}

// claims reads investigationVolumeEvidence's per-claim lookups: a found claim
// with its phase, a not-found claim, or a failed lookup with its cause.
func (b *caseBuilder) claims() {
	for _, item := range b.ev.claims {
		if item.Summary != "Referenced persistent volume claim" {
			continue
		}
		fields := map[string]string{}
		for _, part := range strings.Split(item.Details, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				fields[k] = v
			}
		}
		claim := fields["claim"]
		if !nameToken.MatchString(claim) || fields["pod"] != b.ev.pod.Name {
			continue
		}
		o := investigation.Observation{Code: investigation.CodeClaimFound, Source: investigation.SourceResource,
			Target: b.target("", ""), Detail: investigation.Detail{Reason: kubeReason(fields["phase"]),
				Resource: investigation.Ref{Kind: "PersistentVolumeClaim", Name: claim}}}
		switch cause := fields["source_unavailable"]; cause {
		case "":
		case "not_found":
			o.Code, o.Detail.Reason = investigation.CodeClaimNotFound, ""
		default:
			o.Code, o.Detail.Reason = investigation.CodeClaimLookupFailed, kubeReason(cause)
		}
		b.add("claim", "claim-lookup", o)
	}
}

func (b *caseBuilder) nodeConditions() {
	if b.ev.node == nil || b.ev.node.Name != b.ev.pod.Spec.NodeName {
		return
	}
	for _, cond := range b.ev.node.Status.Conditions {
		switch cond.Type {
		case corev1.NodeMemoryPressure, corev1.NodeDiskPressure, corev1.NodePIDPressure:
			if cond.Status == corev1.ConditionTrue {
				b.add("node", "node-status", investigation.Observation{Code: investigation.CodeNodePressure,
					Source: investigation.SourceResource, Target: b.target("", ""),
					Detail: investigation.Detail{Reason: string(cond.Type)}})
			}
		}
	}
}
