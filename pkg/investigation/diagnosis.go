package investigation

import "time"

// Basis says whether a finding restates its evidence or explains it.
type Basis string

const (
	// BasisDirect restates what the cited evidence itself shows.
	BasisDirect Basis = "direct"
	// BasisInferred is an explanation that connects the cited evidence; no
	// single cited item states it.
	BasisInferred Basis = "inferred"
)

// FindingCode is a stable diagnostic conclusion. Rules that emit findings own
// their codes; this package fixes only the format.
type FindingCode string

// Finding is one conclusion supported by evidence in the same Result. Code is
// the diagnostic truth; Summary is its presentation and must not carry log
// text. Strength never exceeds the weakest cited observation. Limits records
// what the finding leaves unestablished, such as an unverified cause.
type Finding struct {
	ID       string
	Code     FindingCode
	Summary  string
	Basis    Basis
	Strength Strength
	// Certainty is how firmly the rule holds the conclusion, when it says so.
	Certainty Certainty
	Target    Target
	Support   []string // observation IDs in the same Result
	Limits    []Gap
}

// ActionKind is what a recommendation asks the operator to do. The values
// match the action kinds pkg/aianalysis already uses for provider decisions.
type ActionKind string

const (
	ActionNextCheck    ActionKind = "next_check"
	ActionRemediation  ActionKind = "remediation"
	ActionVerification ActionKind = "verification"
)

// ActionCode is a stable recommendation. A next check may reuse a Check value.
type ActionCode string

// Recommendation is guidance for an operator. OpsCart never executes it, and
// it carries no execution state. Findings and Support cite IDs in the same
// Result; Limits records preconditions and what the guidance cannot assume.
// A remediation or verification always cites a finding.
type Recommendation struct {
	Kind     ActionKind
	Code     ActionCode
	Summary  string
	Target   Target
	Findings []string // finding IDs in the same Result
	Support  []string // observation IDs in the same Result
	Limits   []Gap
	Command  Command // optional; zero when none is proposed
}

// Outcome is the diagnostic certainty of a result. It is independent of
// execution: a complete investigation may still have insufficient evidence,
// and an interrupted one may retain valid findings.
type Outcome string

const (
	// OutcomeSupported: findings explain the target, execution completed and
	// no recorded gap contradicts or leaves the explanation unverified.
	OutcomeSupported Outcome = "diagnosis_supported"
	// OutcomePartial: findings exist, but a gap or interruption limits them.
	OutcomePartial Outcome = "diagnosis_partial"
	// OutcomeInsufficient: the evidence supports no explanation.
	OutcomeInsufficient Outcome = "evidence_insufficient"
)

// Result is the provider-independent record of one investigation. It names
// no AI provider and implies no permission to transmit its content. ID
// identifies the investigation. Target is the investigated subject, down to a
// container at most; its Run and Recency stay unset because evidence may span
// runs, and each statement binds its own run. Generation and CapturedAt
// identify the cluster snapshot; zero is unknown. Stop records execution and
// Outcome records diagnostic certainty. Validate enforces the guarantees.
type Result struct {
	ID              string
	Target          Target
	Generation      uint64
	CapturedAt      time.Time
	AssessedAt      time.Time
	Evidence        []Observation
	Findings        []Finding
	Recommendations []Recommendation
	Gaps            []Gap
	Stop            StopReason
	Outcome         Outcome
}
