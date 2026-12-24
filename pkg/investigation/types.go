// Package investigation assesses collected evidence for one incident target and
// proposes at most one next check. It also defines Result, the
// provider-independent record of one investigation's evidence, findings,
// recommendations and gaps. It is pure: it reads no cluster, log or provider
// and executes nothing.
//
// The planner adds only fixed codes, times, counts and durations. It echoes
// identifiers that trusted adapters assign: the Scope, the Pod snapshot and
// each Evidence item's ID, Kind, binding fields (Cluster, Namespace, PodUID,
// Container, ContainerID, Episode), times, Status, Expiry, Outcome, Workload
// and Version. Adapters must derive these from Kubernetes metadata, the
// incident store or a structured classifier, never by passing through log text.
// Validation limits IDs to a short character set, which keeps log lines and
// commands out but does not prove that a value is free of secrets or personal
// data. A result is not reviewed for disclosure to an AI provider.
package investigation

import (
	"errors"
	"time"
)

var (
	// ErrForeignCluster rejects input that carries evidence from another cluster.
	ErrForeignCluster = errors.New("investigation: evidence from a foreign cluster")
	// ErrInvalidInput rejects input that cannot be assessed safely.
	ErrInvalidInput = errors.New("investigation: invalid input")
)

// Episode identifies one open period of an incident. A zero FirstSeen means
// the incident history is unknown.
type Episode struct {
	FirstSeen time.Time
	Reopens   int
}

// Known reports whether the episode is identified.
func (e Episode) Known() bool { return !e.FirstSeen.IsZero() }

// Run identifies one container run. Empty or zero fields are unknown.
type Run struct {
	ContainerID   string
	StartedAt     time.Time
	Restarts      int
	RestartsKnown bool
}

// Recency says which run of a container a statement describes. Kubernetes
// reports the current run and at most the last terminated one.
type Recency string

const (
	RecencyUnknown  Recency = ""
	RecencyCurrent  Recency = "current_run"
	RecencyPrevious Recency = "previous_run"
)

// Target binds an observation or check to one incident subject. Empty or zero
// fields are unknown. Every field is copied from adapter-assigned input.
// Workload is the incident fingerprint; WorkloadKind, WorkloadName,
// WorkloadUID and PodName are Kubernetes metadata. The readiness planner sets
// none of these four or Recency.
type Target struct {
	Cluster      string
	Namespace    string
	Workload     string // workload fingerprint
	WorkloadKind string
	WorkloadName string
	WorkloadUID  string
	Episode      Episode
	PodUID       string
	PodName      string
	Container    string
	Run          Run
	Recency      Recency
}

// Scope is the incident the assessment is for.
type Scope struct {
	Cluster   string
	Namespace string
	Workload  string
	Episode   Episode
}

// Container is one application container in the current pod status.
type Container struct {
	Name    string
	Run     Run
	Running bool
	Ready   bool
}

// Pod is the current pod status snapshot from the cluster's acquisition.
type Pod struct {
	ID          string // evidence ID of this snapshot
	Cluster     string
	Namespace   string
	UID         string
	CollectedAt time.Time
	Containers  []Container
}

// Kind is the type of a collected evidence item.
type Kind string

const (
	KindReadinessProbe Kind = "readiness_probe_failure" // kubelet event
	KindTokenFailure   Kind = "token_acquisition_failure"
	KindLogRead        Kind = "current_log_read"
	KindRunbook        Kind = "runbook"
)

// Expiry is what the evidence says about credential expiry.
type Expiry string

const (
	ExpiryNone      Expiry = ""
	ExpiryReported  Expiry = "reported"  // the application reported expiry
	ExpirySimulated Expiry = "simulated" // a fault drill injected expiry
)

// ReadOutcome is the result of one bounded current log read.
type ReadOutcome string

const (
	ReadLines   ReadOutcome = "lines" // content read and analyzed
	ReadEmpty   ReadOutcome = "empty"
	ReadDenied  ReadOutcome = "denied"
	ReadTimeout ReadOutcome = "timeout"
)

// Evidence is one collected item. Kind-specific fields are ignored for other
// kinds. Empty or zero fields are unknown. Container is the probe event's
// fieldPath container for a probe failure. For a log read, At is the latest
// line time if any and CollectedAt is when the read was attempted; a denial
// has no line time and may have no ContainerID. A runbook may set Cluster and
// Namespace to scope itself; if omitted it applies globally to its Workload.
type Evidence struct {
	ID          string
	Kind        Kind
	Cluster     string
	Namespace   string
	PodUID      string
	Container   string
	ContainerID string
	Episode     Episode // episode the item was collected for, if recorded
	At          time.Time
	CollectedAt time.Time
	Status      int         // HTTP status of a probe or token request
	Expiry      Expiry      // token failure only
	Outcome     ReadOutcome // log read only
	Workload    string      // runbook only: workload fingerprint it matches
	Version     string      // runbook only
}

// Access describes what the caller can currently collect.
type Access struct {
	LogsDisabled bool
	Stale        bool // cluster acquisition reported stale
}

// Input is everything one assessment reads. Assess does not modify it.
type Input struct {
	Now      time.Time
	Window   time.Duration // proximity window; zero is not configured
	Budget   int           // remaining planner steps
	Scope    Scope
	Pod      Pod
	Selected string // operator-chosen read target, used only if attribution fails
	Access   Access
	Evidence []Evidence
}

// Source is where an observation came from.
type Source string

const (
	SourcePodStatus    Source = "pod_status"
	SourceKubeletEvent Source = "kubelet_event"
	SourceContainerLog Source = "container_log"
	SourceRunbook      Source = "runbook"
	SourceDerived      Source = "derived"        // computed from cited observations
	SourceClusterEvent Source = "cluster_event"  // event from a component other than the kubelet
	SourceResource     Source = "resource_state" // another Kubernetes object, from the snapshot or a read
	SourceConfig       Source = "workload_configuration"
)

// Strength is how much an observation establishes, independent of its source.
type Strength string

const (
	StrengthObserved   Strength = "observed"   // Kubernetes or the reader observed it
	StrengthReported   Strength = "reported"   // the application's own log says so
	StrengthSimulated  Strength = "simulated"  // injected, not a real condition
	StrengthDocumented Strength = "documented" // documentation, not runtime state
	StrengthCorrelated Strength = "correlated" // temporal proximity, not cause
)

// Code is a fixed observation statement.
type Code string

const (
	CodeRunningUnready    Code = "container_running_unready"
	CodeProbeFailed       Code = "readiness_probe_failed"
	CodeLogEmpty          Code = "current_log_empty" // read permitted, no data
	CodeTokenRejected     Code = "token_request_rejected"
	CodeExpiryReported    Code = "expiry_reported_by_application"
	CodeExpirySimulated   Code = "expiry_simulated"
	CodeDependencyDoc     Code = "dependency_documented"
	CodeFailuresProximate Code = "failures_within_window"

	// CodeRequestFailed is a request the application reported as failed with
	// Status 400-599. Detail carries its operation, dependency, method, path
	// and direction as the application labelled them.
	CodeRequestFailed Code = "application_request_failed"
	// CodeInitContainer: the pod specification runs Target.Container as an
	// init container.
	CodeInitContainer Code = "init_container"
	// CodeClaimFound, CodeClaimNotFound and CodeClaimLookupFailed are the
	// outcomes of reading the claim in Detail.Resource that the pod in Target
	// references. A failed lookup carries its cause in Detail.Reason and
	// leaves existence unknown; only not found establishes absence. A found
	// claim's Detail.Reason is its phase when the lookup reported one.
	CodeClaimFound        Code = "volume_claim_found"
	CodeClaimNotFound     Code = "volume_claim_not_found"
	CodeClaimLookupFailed Code = "volume_claim_lookup_failed"
	// CodePodUnscheduled is the pod's own scheduling condition; CodeSchedulingFailed
	// is a FailedScheduling event.
	CodePodUnscheduled   Code = "pod_unscheduled"
	CodeSchedulingFailed Code = "scheduling_failed"
	// CodeRouteDeclared: configuration declares Detail.Method and Detail.Path
	// for Detail.Operation on Detail.Dependency. Target names the workload that
	// owns the route configuration; without one, ownership is not established.
	CodeRouteDeclared Code = "dependency_route_declared"
)

// Observation is one supported statement about the target. An unavailable
// fact is never an observation: it is a Gap. ID is the observation's reference
// inside a Result and is empty in planner assessments. Support cites the
// collected evidence items it was derived from.
type Observation struct {
	ID          string
	Code        Code
	Source      Source
	Strength    Strength
	EvidenceAt  time.Time // zero when unknown
	CollectedAt time.Time // zero when unknown
	Target      Target
	Support     []string      // evidence IDs
	Status      int           // HTTP status, when the code carries one
	Interval    time.Duration // proximity only
	Detail      Detail
}

// Detail holds the structured values an observation states. Empty or zero
// fields are unknown. Each string is one bounded token without whitespace or
// control characters, which keeps log lines and object dumps out; it does not
// prove that a value carries no sensitive data, and a Detail is not reviewed
// for disclosure to an AI provider.
type Detail struct {
	Reason        string // Kubernetes reason or a reported error code
	ExitCode      int
	ExitCodeKnown bool
	Exception     string // exception or error type the application reported
	File          string // source file the application reported
	Line          int    // source line in File
	Key           string // configuration key the evidence names
	Host          string // network host the evidence names, without user or path
	Path          string // HTTP path of a probe or request, without query
	Resource      Ref    // Kubernetes object the evidence refers to
	Operation     string // operation label the application reported
	Dependency    string // dependency label the application reported
	Method        string // HTTP method
	Outbound      bool   // the application reported the request as outbound
	Expiry        Expiry // what the application said about credential expiry
	Image         string // container image reference the evidence names
	Signal        int    // signal Kubernetes reported for a termination
	Count         int    // occurrences or nodes the evidence reports; zero is unknown
	Probe         ProbeDetail
	Resources     ResourceDetail
	Failure       FailureDetail // structure of an application-reported failure
	Message       KubeMessage   `json:"-"` // what Kubernetes says with Reason
}

// Ref names a Kubernetes object in the target's namespace.
type Ref struct {
	Kind string
	Name string
}

// GapCode names missing, excluded or untrustworthy evidence.
type GapCode string

const (
	GapStale            GapCode = "acquisition_stale"
	GapHistoryMissing   GapCode = "history_missing"
	GapPriorEpisode     GapCode = "prior_episode"
	GapUnknownCluster   GapCode = "unknown_cluster"
	GapUnknownPod       GapCode = "unknown_pod"
	GapUnknownName      GapCode = "unknown_container"
	GapReplacedPod      GapCode = "replaced_pod"
	GapOtherTarget      GapCode = "other_target"
	GapOtherContainer   GapCode = "other_container"
	GapUnattributed     GapCode = "probe_not_attributed"
	GapNoSelection      GapCode = "selection_not_found"
	GapNotRunning       GapCode = "container_not_running"
	GapRunUnconfirmed   GapCode = "run_not_confirmed"
	GapInconsistentTime GapCode = "inconsistent_time"
	GapUnknownRun       GapCode = "unknown_run"
	GapBeforeCandidate  GapCode = "probe_before_candidate_start"
	GapPreviousRun      GapCode = "previous_run"
	GapUnknownTime      GapCode = "unknown_time"
	GapFutureTime       GapCode = "time_after_assessment"
	GapWindowUnset      GapCode = "window_not_configured"
	GapOutsideWindow    GapCode = "outside_window"
	GapUnsupported      GapCode = "unsupported_evidence"
	GapRunbookMismatch  GapCode = "runbook_not_matched"
	GapLogsDisabled     GapCode = "logs_disabled"
	GapLogDenied        GapCode = "log_read_denied"  // no permission; not retried
	GapLogTimeout       GapCode = "log_read_timeout" // no answer; not staleness
	GapNoProbe          GapCode = "no_current_probe_failure"
	GapCauseUnverified  GapCode = "cause_not_verified"
	GapLogUnavailable   GapCode = "log_unavailable" // answered, but no log is retained
	GapAccessDenied     GapCode = "access_denied"   // a non-log read was refused
	GapExpired          GapCode = "evidence_expired"
	GapConfigUnknown    GapCode = "configuration_unknown"
	GapConflict         GapCode = "conflicting_evidence"
	GapReadTimeout      GapCode = "read_timeout" // a non-log read got no answer
	GapReadFailed       GapCode = "read_failed"  // a non-log read failed otherwise
)

// Gap is one limitation of the assessment.
type Gap struct {
	Code    GapCode
	Support []string
}

// Check is a fixed next check. The planner proposes it and never runs it.
type Check string

const (
	CheckCurrentLog       Check = "read_current_log"
	CheckReadinessDep     Check = "check_readiness_dependency"
	CheckIdentityProvider Check = "check_identity_provider_diagnostic"
)

// Step is one proposed check for an operator or a separate executor.
type Step struct {
	Check   Check
	Target  Target
	Support []string
}

// StopReason is why the planner stopped.
type StopReason string

const (
	StopProposed   StopReason = "next_check_proposed"
	StopAmbiguous  StopReason = "target_ambiguous"
	StopNotRunning StopReason = "container_not_running"
	StopNoSupport  StopReason = "no_current_support"
	StopStale      StopReason = "acquisition_stale"
	StopBudget     StopReason = "budget_exhausted"
	StopCanceled   StopReason = "canceled"
	StopDeadline   StopReason = "deadline_exceeded"
	// StopComplete ends an investigation whose selected steps all ran. The
	// readiness planner never returns it.
	StopComplete StopReason = "complete"
)

// Assessment is the result of one pass. Next is nil unless Stop is StopProposed.
type Assessment struct {
	AssessedAt   time.Time
	Target       Target
	Observations []Observation
	Gaps         []Gap
	Next         *Step
	Stop         StopReason
}
