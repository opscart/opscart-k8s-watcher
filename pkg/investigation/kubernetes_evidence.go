package investigation

// Kubernetes evidence vocabulary for the diagnostic families. Adapters derive
// each observation from pod status, pod specification, events and lookups the
// caller already holds, and classify Kubernetes messages into the fixed
// reasons below; no message text reaches an observation. Targets follow the
// Case rules: a container's current state has Recency current, its last
// termination Recency previous with that run's ContainerID and StartedAt, and
// pod-scoped facts name the pod without a container.
const (
	// CodeContainerWaiting is the container's current waiting state, with
	// Detail.Reason as Kubernetes reports it and Target.Run.Restarts.
	CodeContainerWaiting Code = "container_waiting"
	// CodeContainerTerminated is how a run ended: Detail.Reason, ExitCode
	// and Signal, EvidenceAt the finish time and Target.Run.StartedAt its start.
	CodeContainerTerminated Code = "container_terminated"
	// CodeRunningReady is a running container that reports Ready; its
	// Target.Run.StartedAt is the current run's start.
	CodeRunningReady Code = "container_running_ready"
	// CodeRestartPolicy is the pod's restartPolicy in Detail.Reason.
	CodeRestartPolicy Code = "restart_policy"
	// CodeContainerSpec states that the container's specification was read:
	// Detail.Image and Detail.Resources. An empty quantity is not set.
	CodeContainerSpec Code = "container_spec"
	// CodeProbeConfigured is one configured probe in Detail.Probe, with an
	// HTTP probe's path in Detail.Path. A spec without one has no such probe.
	CodeProbeConfigured Code = "probe_configured"
	// CodeLivenessFailed and CodeStartupFailed are kubelet probe failure
	// events, like CodeProbeFailed for readiness: Status for an HTTP response,
	// otherwise Detail.Reason ProbeRefused, ProbeTimeout or ProbeOther, and
	// Detail.Count occurrences. EvidenceAt is the latest known occurrence.
	CodeLivenessFailed Code = "liveness_probe_failed"
	CodeStartupFailed  Code = "startup_probe_failed"
	// CodeProbeRestart is a kubelet Killing event saying the container is
	// restarted because the probe in Detail.Probe.Kind failed.
	CodeProbeRestart Code = "probe_restart_triggered"
	// CodeImagePullFailed is a kubelet pull failure event: Detail.Reason a
	// Pull* reason, Detail.Image the image and Detail.Host its registry.
	CodeImagePullFailed Code = "image_pull_failed"
	// CodePullSecretReferenced names one imagePullSecret of the pod in
	// Detail.Resource. Its content is never read.
	CodePullSecretReferenced Code = "image_pull_secret_referenced"
	// CodeConfigMissing is a configuration object or key that Kubernetes
	// reported missing while creating the container: Detail.Resource, and
	// Detail.Key with Detail.Reason ConfigKeyMissing for a missing key.
	CodeConfigMissing Code = "configuration_reference_missing"
	// CodeSchedulingBlocker is one blocker of the latest FailedScheduling
	// event: Detail.Reason a Blocker* reason, Detail.Count the nodes it names,
	// Detail.Key a taint key or resource name, Detail.Resource a named claim.
	CodeSchedulingBlocker Code = "scheduling_blocker"
	// CodeVolumeFailed is a FailedMount or FailedAttachVolume event, by
	// Detail.Reason, about the pod.
	CodeVolumeFailed Code = "volume_operation_failed"
	// CodeNodePressure is a pressure condition, in Detail.Reason, that the
	// pod's node reports as true.
	CodeNodePressure Code = "node_pressure"
	// CodePodEvicted is a pod the kubelet evicted; Detail.Reason is the
	// resource it reported as low, when it named one.
	CodePodEvicted Code = "pod_evicted"
	// CodeEventLookupFailed is a failed read of the pod's events; the cause is
	// in Detail.Reason as for a claim lookup. Event evidence is then unknown.
	CodeEventLookupFailed Code = "event_lookup_failed"
)

// Classified probe failure outputs (Detail.Reason) other than an HTTP status.
const (
	ProbeRefused = "connection_refused"
	ProbeTimeout = "timeout"
	ProbeOther   = "unclassified"
)

// Probe kinds and handlers (Detail.Probe).
const (
	ProbeLiveness  = "liveness"
	ProbeReadiness = "readiness"
	ProbeStartup   = "startup"

	HandlerHTTP = "http_get"
	HandlerTCP  = "tcp_socket"
	HandlerGRPC = "grpc"
	HandlerExec = "exec"
)

// Classified image pull errors (Detail.Reason of CodeImagePullFailed).
// PullDenied is a registry answer that does not distinguish a missing
// repository from missing authorization.
const (
	PullAuthRejected = "auth_rejected"
	PullNotFound     = "not_found"
	PullDenied       = "repository_denied"
	PullDNS          = "dns_failure"
	PullConnectivity = "connectivity_failure"
	PullTLS          = "tls_failure"
	PullRateLimited  = "rate_limited"
	PullOther        = "unclassified"
)

// Classified scheduler blockers (Detail.Reason of CodeSchedulingBlocker).
const (
	BlockerCPU            = "insufficient_cpu"
	BlockerMemory         = "insufficient_memory"
	BlockerResource       = "insufficient_resource" // Detail.Key names it
	BlockerPods           = "too_many_pods"
	BlockerTaint          = "untolerated_taint"
	BlockerNodeSelection  = "node_affinity_mismatch"
	BlockerPodAffinity    = "pod_affinity_mismatch"
	BlockerUnschedulable  = "node_unschedulable"
	BlockerUnboundClaim   = "unbound_claim"
	BlockerClaimNotFound  = "claim_not_found"
	BlockerVolumeTopology = "volume_node_affinity_conflict"
	BlockerOther          = "unclassified"
)

// ConfigKeyMissing marks a missing key in a configuration object that exists.
const ConfigKeyMissing = "key_not_found"

// Gaps the Kubernetes diagnostic families record.
const (
	GapTerminationUnknown GapCode = "termination_not_reported"
	GapUsageUnknown       GapCode = "resource_usage_unknown"
	GapSchedulerReason    GapCode = "scheduler_reason_not_reported"
	GapRecovered          GapCode = "condition_not_current" // the container now reports Ready
	GapEventsUnknown      GapCode = "events_unavailable"
	GapBounded            GapCode = "result_bounded" // lower-priority findings omitted
)

// ProbeDetail is a probe's configuration. Zero timing values are unknown.
type ProbeDetail struct {
	Kind         string // ProbeLiveness, ProbeReadiness or ProbeStartup
	Handler      string // Handler* value
	Port         string // numeric or named port
	InitialDelay int    // seconds
	Period       int    // seconds
	Timeout      int    // seconds
	Threshold    int    // consecutive failures
}

// ResourceDetail is a container's configured requests and limits as
// Kubernetes quantities.
type ResourceDetail struct {
	CPURequest, CPULimit       string
	MemoryRequest, MemoryLimit string
}
