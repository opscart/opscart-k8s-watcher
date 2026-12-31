package compare

import (
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// ConfigMapPolicyV1 identifies the rules of docs/ConfigMap-Comparison.md. It
// changes independently of the workload policy.
const (
	ConfigMapPolicyV1      PolicyVersion = "configmap-v1"
	CurrentConfigMapPolicy               = ConfigMapPolicyV1
)

// ConfigMapResult is one finished comparison of two ConfigMap inventories. It
// holds names, key names, counts and states, and no value or digest.
type ConfigMapResult struct {
	Policy    PolicyVersion  `json:"policy"`
	Reference ConfigMapScope `json:"reference"`
	Target    ConfigMapScope `json:"target"`
	// Completeness is what the two reads allow together. Without a complete
	// one, few or no rows do not mean few or no differences.
	Completeness Completeness     `json:"completeness"`
	Summary      ConfigMapSummary `json:"summary"`
	// Namespaces is the evidence behind each side's NamespaceState.
	Namespaces Evidence `json:"namespaces"`
	// Excluded lists the ConfigMaps that no row and no count covers.
	Excluded []ConfigMapExclusion `json:"excluded"`
	// NotCompared lists what no row says anything about.
	NotCompared []Category `json:"not_compared"`
	// ConfigMaps is ordered by name.
	ConfigMaps []ConfigMap `json:"config_maps"`
}

// ConfigMapScope names one side and says how its ConfigMaps were read.
type ConfigMapScope struct {
	Cluster        string               `json:"cluster"`
	Namespace      string               `json:"namespace"`
	NamespaceState NamespaceState       `json:"namespace_state"`
	Read           ConfigMapReadState   `json:"read"`
	Failure        clusterstate.Failure `json:"failure,omitempty"`
	ReadAt         time.Time            `json:"read_at,omitzero"`
	// ConfigMapCount leaves out excluded ConfigMaps. It is nil when the read
	// is not complete: the number is then unknown.
	ConfigMapCount *int `json:"config_map_count,omitempty"`
}

// ConfigMapStatus is a row's outcome. Every row has exactly one.
type ConfigMapStatus string

const (
	// ConfigMapUnchanged: everything was compared, and nothing differs.
	ConfigMapUnchanged ConfigMapStatus = "unchanged"
	// ConfigMapChanged: at least one difference is proven. Coverage.Complete
	// says whether there could be more.
	ConfigMapChanged ConfigMapStatus = "changed"
	// ConfigMapReferenceOnly and ConfigMapTargetOnly: the other side was read
	// completely, its namespace exists, and it does not have the ConfigMap.
	ConfigMapReferenceOnly ConfigMapStatus = "reference-only"
	ConfigMapTargetOnly    ConfigMapStatus = "target-only"
	// ConfigMapIncomplete: both sides have the ConfigMap, no difference was
	// found, and not everything could be compared.
	ConfigMapIncomplete ConfigMapStatus = "incomplete"
	// ConfigMapNotComparable: there is no pair, and the evidence does not
	// show that the ConfigMap is missing.
	ConfigMapNotComparable ConfigMapStatus = "not-comparable"
)

// These reasons explain ConfigMap rows, next to the namespace reasons and
// ReasonDuplicateIdentity.
const (
	ReasonReferenceReadPartial     Reason = "reference-read-partial"
	ReasonTargetReadPartial        Reason = "target-read-partial"
	ReasonReferenceReadUnavailable Reason = "reference-read-unavailable"
	ReasonTargetReadUnavailable    Reason = "target-read-unavailable"
	ReasonReferenceContentsNotRead Reason = "reference-contents-not-read"
	ReasonTargetContentsNotRead    Reason = "target-contents-not-read"
	ReasonKeyInDataAndBinaryData   Reason = "key-in-data-and-binary-data"
)

// ConfigMap is one result row.
type ConfigMap struct {
	Name   string          `json:"name"`
	Status ConfigMapStatus `json:"status"`
	// ReferenceKeys and TargetKeys count a side's keys. They are nil when the
	// side does not have the ConfigMap or its contents were not read.
	ReferenceKeys *int `json:"reference_keys,omitempty"`
	TargetKeys    *int `json:"target_keys,omitempty"`
	// Drift is nil when no contents were compared. Its counts are lower
	// bounds when Coverage is not complete.
	Drift *ConfigMapKeyDrift `json:"drift,omitempty"`
	// Keys lists the differing keys by name.
	Keys []ConfigMapKey `json:"keys,omitempty"`
	// Immutable is set when the sides' immutable settings differ.
	Immutable *ConfigMapImmutable `json:"immutable,omitempty"`
	// Gaps says why the row is not fully compared.
	Gaps     []ConfigMapGap    `json:"gaps,omitempty"`
	Coverage ConfigMapCoverage `json:"coverage"`
}

// ConfigMapKeyDrift counts differing keys. Changed includes moved keys.
type ConfigMapKeyDrift struct {
	Changed       int `json:"changed"`
	ReferenceOnly int `json:"reference_only"`
	TargetOnly    int `json:"target_only"`
}

// ConfigMapKeyChange says how a key differs.
type ConfigMapKeyChange string

const (
	KeyReferenceOnly ConfigMapKeyChange = "reference-only"
	KeyTargetOnly    ConfigMapKeyChange = "target-only"
	// KeyValueChanged: the bytes differ.
	KeyValueChanged ConfigMapKeyChange = "value-changed"
	// KeyMoved: the bytes are equal, but one side holds them in data and the
	// other in binaryData. Variables can only be set from data.
	KeyMoved           ConfigMapKeyChange = "moved"
	KeyMovedAndChanged ConfigMapKeyChange = "moved-and-value-changed"
)

// ConfigMapFormatting names the only thing in which two different texts
// differ. It does not say that the difference has no effect: CRLF breaks
// scripts, and trailing spaces belong to a value in a properties file.
type ConfigMapFormatting string

const (
	FormattingLineEndings        ConfigMapFormatting = "line-endings"
	FormattingFinalNewline       ConfigMapFormatting = "final-newline"
	FormattingTrailingWhitespace ConfigMapFormatting = "trailing-whitespace"
	// FormattingMixed: more than one of the others.
	FormattingMixed ConfigMapFormatting = "mixed-whitespace"
)

// ConfigMapKey is one key that differs.
type ConfigMapKey struct {
	Name      string             `json:"name"`
	Change    ConfigMapKeyChange `json:"change"`
	Reference ConfigMapKeySide   `json:"reference"`
	Target    ConfigMapKeySide   `json:"target"`
	// Formatting is set when a data value differs in formatting only.
	Formatting ConfigMapFormatting `json:"formatting,omitempty"`
}

// ConfigMapKeySide is what a result shows of one side's value.
type ConfigMapKeySide struct {
	State   ConfigMapKeyState `json:"state"`
	Storage ConfigMapStorage  `json:"storage,omitempty"`
}

// ConfigMapKeyState separates an empty value from a missing key.
type ConfigMapKeyState string

const (
	KeyAbsent   ConfigMapKeyState = "absent"
	KeyEmpty    ConfigMapKeyState = "empty"
	KeyNonEmpty ConfigMapKeyState = "non-empty"
	// KeyAmbiguous: the side holds the key in data and in binaryData.
	KeyAmbiguous ConfigMapKeyState = "ambiguous"
)

// ConfigMapStorage is the ConfigMap field that holds a key.
type ConfigMapStorage string

const (
	StorageData       ConfigMapStorage = "data"
	StorageBinaryData ConfigMapStorage = "binaryData"
)

// ConfigMapImmutable holds both sides' settings. Omitted means false.
type ConfigMapImmutable struct {
	Reference bool `json:"reference"`
	Target    bool `json:"target"`
}

// ConfigMapGap is missing evidence. Key is empty when it concerns the whole
// ConfigMap.
type ConfigMapGap struct {
	Key    string `json:"key,omitempty"`
	Reason Reason `json:"reason"`
}

// ConfigMapCoverage counts the key names of both sides together. Keys =
// Compared + Unavailable. A key that only one side has is compared.
type ConfigMapCoverage struct {
	Keys        int `json:"keys"`
	Compared    int `json:"compared"`
	Unavailable int `json:"unavailable"`
	// Complete: both sides' contents were read and every key was compared.
	Complete bool `json:"complete"`
}

// Presence says whether a side has an excluded ConfigMap.
type Presence string

const (
	PresencePresent Presence = "present"
	PresenceAbsent  Presence = "absent"
	PresenceUnknown Presence = "unknown"
)

// ConfigMapExclusion is one ConfigMap that the policy leaves out.
type ConfigMapExclusion struct {
	Name      string   `json:"name"`
	Reference Presence `json:"reference"`
	Target    Presence `json:"target"`
}

// rootCAConfigMap is published by Kubernetes in every namespace. It holds the
// cluster's own certificate, so it differs between any two clusters.
const rootCAConfigMap = "kube-root-ca.crt"

// ConfigMapSummary counts rows by status.
type ConfigMapSummary struct {
	Total         int `json:"total"`
	Unchanged     int `json:"unchanged"`
	Changed       int `json:"changed"`
	ReferenceOnly int `json:"reference_only"`
	TargetOnly    int `json:"target_only"`
	Incomplete    int `json:"incomplete"`
	NotComparable int `json:"not_comparable"`
	// ChangedPartial is the part of Changed without complete coverage.
	ChangedPartial int `json:"changed_partial"`
}

func (s *ConfigMapSummary) add(row *ConfigMap) {
	s.Total++
	switch row.Status {
	case ConfigMapUnchanged:
		s.Unchanged++
	case ConfigMapChanged:
		s.Changed++
		if !row.Coverage.Complete {
			s.ChangedPartial++
		}
	case ConfigMapReferenceOnly:
		s.ReferenceOnly++
	case ConfigMapTargetOnly:
		s.TargetOnly++
	case ConfigMapIncomplete:
		s.Incomplete++
	case ConfigMapNotComparable:
		s.NotComparable++
	}
}
