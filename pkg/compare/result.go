package compare

import (
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// Result is one finished comparison. It holds no Kubernetes object and no
// protected value.
type Result struct {
	Policy    PolicyVersion `json:"policy"`
	Reference Scope         `json:"reference"`
	Target    Scope         `json:"target"`
	Summary   Summary       `json:"summary"`
	// Evidence is each resource kind the comparison read: the compared kinds,
	// HorizontalPodAutoscalers when one of them is scalable, and Namespaces.
	Evidence []Evidence `json:"evidence"`
	// Excluded lists what no row of a kind says anything about.
	Excluded []KindExclusions `json:"excluded"`
	// Workloads is ordered by kind (Kinds) and then by name.
	Workloads []Workload `json:"workloads"`
}

// Scope names one side.
type Scope struct {
	Cluster        string         `json:"cluster"`
	Namespace      string         `json:"namespace"`
	NamespaceState NamespaceState `json:"namespace_state"`
	// WorkloadCount counts the side's objects of the compared kinds, so an empty
	// namespace can be told from a populated one. It is nil when one of the
	// kinds is not current: the count is then unknown.
	WorkloadCount *int `json:"workload_count,omitempty"`
}

// KindExclusions is what the policy does not compare for a kind.
type KindExclusions struct {
	Kind       Kind       `json:"kind"`
	Categories []Category `json:"categories"`
}

// Completeness is what two inventories of one kind allow together.
type Completeness string

const (
	// CompletenessComplete: both are current, so an absence is a finding.
	CompletenessComplete Completeness = "complete"
	// CompletenessPartial: both exist, but at least one is only last known.
	CompletenessPartial Completeness = "partial"
	// CompletenessNone: at least one was never loaded.
	CompletenessNone Completeness = "not-comparable"
)

// Evidence is one resource kind's availability on both sides, as their
// snapshots recorded it.
type Evidence struct {
	Resource     clusterstate.ResourceKind `json:"resource"`
	Completeness Completeness              `json:"completeness"`
	Reference    SideEvidence              `json:"reference"`
	Target       SideEvidence              `json:"target"`
}

// AvailabilityNoSnapshot is the availability of every kind on a side that has
// no snapshot. It adds the one state a snapshot cannot report itself.
const AvailabilityNoSnapshot clusterstate.Availability = "NO_SNAPSHOT"

// SideEvidence is clusterstate.KindHealth for serialization.
type SideEvidence struct {
	Availability clusterstate.Availability `json:"availability"`
	Failure      clusterstate.Failure      `json:"failure,omitempty"`
	Since        time.Time                 `json:"since,omitzero"`
}

func (e SideEvidence) current() bool { return e.Availability == clusterstate.AvailabilityCurrent }

// Pairing says whether a workload exists on both sides.
type Pairing string

const (
	PairingPaired Pairing = "paired"
	// PairingReferenceOnly and PairingTargetOnly: the other side's namespace
	// exists, and its current inventory does not hold the workload.
	PairingReferenceOnly Pairing = "reference-only"
	PairingTargetOnly    Pairing = "target-only"
	// PairingAmbiguous: one side holds several workloads of this identity.
	PairingAmbiguous Pairing = "ambiguous"
	// PairingNotComparable: seen on one side, and the other side's inventory
	// or namespace cannot show whether it is missing there.
	PairingNotComparable Pairing = "not-comparable"
)

// Configuration is the outcome for the compared fields. It never covers the
// excluded categories.
type Configuration string

const (
	// ConfigurationMatch: every applicable field was compared on current
	// evidence, and none differs.
	ConfigurationMatch Configuration = "match"
	// ConfigurationDifferent: at least one field differs. Coverage.Complete
	// says whether there could be more. It is not a defect by itself.
	ConfigurationDifferent Configuration = "different"
	// ConfigurationIncomplete: no difference found, but required evidence is
	// missing.
	ConfigurationIncomplete Configuration = "incomplete"
	// ConfigurationNotComparable: there is no pair to compare.
	ConfigurationNotComparable Configuration = "not-comparable"
)

// Reason explains a limited row or an unavailable field.
type Reason string

const (
	ReasonReferenceNotCurrent Reason = "reference-inventory-not-current"
	ReasonTargetNotCurrent    Reason = "target-inventory-not-current"
	ReasonDuplicateIdentity   Reason = "duplicate-identity"
	// The namespace reasons explain only why a workload that one side lacks
	// is not reported as missing there.
	ReasonReferenceNamespaceNotFound   Reason = "reference-namespace-not-found"
	ReasonTargetNamespaceNotFound      Reason = "target-namespace-not-found"
	ReasonReferenceNamespaceUnverified Reason = "reference-namespace-unverified"
	ReasonTargetNamespaceUnverified    Reason = "target-namespace-unverified"
	// ReasonDuplicateNames: a variable is declared several times, and
	// whether the declarations have the same effect cannot be established.
	ReasonDuplicateNames Reason = "duplicate-names"
	// ReasonUnrecognized: the object uses a type this version cannot read.
	ReasonUnrecognized  Reason = "unrecognized-type"
	ReasonHPANotCurrent Reason = "autoscaler-inventory-not-current"
	ReasonHPAAmbiguous  Reason = "autoscaler-association-ambiguous"
)

// Workload is one result row.
type Workload struct {
	Kind          Kind          `json:"kind"`
	Name          string        `json:"name"`
	Pairing       Pairing       `json:"pairing"`
	Configuration Configuration `json:"configuration"`
	Reasons       []Reason      `json:"reasons,omitempty"`
	Differences   []Difference  `json:"differences,omitempty"`
	Unavailable   []Gap         `json:"unavailable,omitempty"`
	Coverage      Coverage      `json:"coverage"`
	// Scaling is operational information, set for paired scalable kinds.
	Scaling *Scaling `json:"scaling,omitempty"`
	Health  Health   `json:"health"`
}

// Location says where in a workload a field is. It is empty for a field of
// the workload itself. Field and Location together are unique in a row.
type Location struct {
	ContainerType ContainerType `json:"container_type,omitempty"`
	Container     string        `json:"container,omitempty"`
	Probe         string        `json:"probe,omitempty"`
	// Item is the variable, volume, mount path, header or resource.
	Item string `json:"item,omitempty"`
	// Key is a second name within Item, such as a volume's item path.
	Key string `json:"key,omitempty"`
}

// ContainerType separates containers with different lifecycles.
type ContainerType string

const (
	ContainerRegular ContainerType = "container"
	ContainerInit    ContainerType = "init"
	// ContainerSidecar is an init container declared with restartPolicy
	// Always.
	ContainerSidecar ContainerType = "sidecar"
)

// ValueState says whether a side declares a field.
type ValueState string

const (
	ValueDeclared ValueState = "declared"
	ValueAbsent   ValueState = "absent"
	// ValueProtected: declared, and deliberately not shown.
	ValueProtected ValueState = "protected"
)

// Value is a field's projection. Text is set only for ValueDeclared.
type Value struct {
	State ValueState `json:"state"`
	Text  string     `json:"text,omitempty"`
}

// Difference is one confirmed difference. Two protected values can look the
// same here; being listed is what says that they are not.
type Difference struct {
	Field     FieldID  `json:"field"`
	Location  Location `json:"location"`
	Reference Value    `json:"reference"`
	Target    Value    `json:"target"`
	// Images holds both full image references when Field is a part of one. It
	// is context, not another difference.
	Images *Images `json:"images,omitempty"`
}

// Images is the pair of references an image difference comes from.
type Images struct {
	Reference string `json:"reference"`
	Target    string `json:"target"`
}

// Gap is an applicable field that could not be compared.
type Gap struct {
	Field    FieldID  `json:"field"`
	Location Location `json:"location"`
	Reason   Reason   `json:"reason"`
}

// Coverage counts fields. Applicable = Compared + Unavailable, and Compared =
// Matching + Different. docs/Workload-Comparison.md defines what counts.
type Coverage struct {
	Applicable  int `json:"applicable"`
	Compared    int `json:"compared"`
	Matching    int `json:"matching"`
	Different   int `json:"different"`
	Unavailable int `json:"unavailable"`
	// Complete is false when a field was unavailable or an inventory was not
	// current.
	Complete bool `json:"complete"`
	// Limitations are the excluded categories that compared fields of this
	// workload lead to, such as the contents of a referenced Secret. The
	// other categories in Result.Excluded apply as well.
	Limitations []Category `json:"limitations,omitempty"`
}

// Summary counts rows. The configuration counts cover paired rows only.
type Summary struct {
	Total         int `json:"total"`
	Paired        int `json:"paired"`
	ReferenceOnly int `json:"reference_only"`
	TargetOnly    int `json:"target_only"`
	Ambiguous     int `json:"ambiguous"`
	NotComparable int `json:"not_comparable"`

	Match      int `json:"match"`
	Different  int `json:"different"`
	Incomplete int `json:"incomplete"`
	// DifferentPartial is the part of Different without complete coverage.
	DifferentPartial int `json:"different_partial"`
}

func (s *Summary) add(w *Workload) {
	s.Total++
	switch w.Pairing {
	case PairingPaired:
		s.Paired++
	case PairingReferenceOnly:
		s.ReferenceOnly++
	case PairingTargetOnly:
		s.TargetOnly++
	case PairingAmbiguous:
		s.Ambiguous++
	case PairingNotComparable:
		s.NotComparable++
	}
	switch w.Configuration {
	case ConfigurationMatch:
		s.Match++
	case ConfigurationDifferent:
		s.Different++
		if !w.Coverage.Complete {
			s.DifferentPartial++
		}
	case ConfigurationIncomplete:
		s.Incomplete++
	}
}
