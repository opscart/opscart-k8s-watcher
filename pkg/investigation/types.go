// Package investigation assesses collected evidence for one incident target and
// proposes at most one next check. It is pure: it reads no cluster, log or
// provider and executes nothing.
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

// Target binds an observation or check to one incident subject. Empty or zero
// fields are unknown. Every field is copied from adapter-assigned input.
type Target struct {
	Cluster   string
	Namespace string
	Workload  string // workload fingerprint
	Episode   Episode
	PodUID    string
	Container string
	Run       Run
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
	SourceDerived      Source = "derived" // computed from cited observations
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
)

// Observation is one supported statement about the target.
type Observation struct {
	Code        Code
	Source      Source
	Strength    Strength
	EvidenceAt  time.Time // zero when unknown
	CollectedAt time.Time // zero when unknown
	Target      Target
	Support     []string      // evidence IDs
	Status      int           // HTTP status, when the code carries one
	Interval    time.Duration // proximity only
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
