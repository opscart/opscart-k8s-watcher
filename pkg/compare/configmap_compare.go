package compare

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// ConfigMapReadState says how much of a namespace's ConfigMaps a reader got.
type ConfigMapReadState string

const (
	// ConfigMapReadComplete: the whole list was read. It may be empty.
	ConfigMapReadComplete ConfigMapReadState = "complete"
	// ConfigMapReadPartial: reading stopped early. The ConfigMaps read are
	// valid, and there may be others.
	ConfigMapReadPartial ConfigMapReadState = "partial"
	// ConfigMapReadUnavailable: nothing was read.
	ConfigMapReadUnavailable ConfigMapReadState = "unavailable"
)

// FailureReadLimit is the failure of a read that stopped at the reader's own
// limit. It adds the one cause that acquisition cannot report.
const FailureReadLimit clusterstate.Failure = "read-limit-reached"

// ConfigMapInventory is what one read of a namespace returned. A read that
// failed must say so: the zero value is refused, so a forgotten error cannot
// pass as an empty namespace.
type ConfigMapInventory struct {
	State ConfigMapReadState
	// Failure is required unless State is complete.
	Failure clusterstate.Failure
	ReadAt  time.Time
	// Items holds every ConfigMap read, including those the policy excludes.
	Items []ReducedConfigMap
}

// ConfigMapSide is one namespace of one cluster. Its snapshot shows whether
// the namespace exists, because listing a namespace that does not exist
// succeeds and returns nothing.
type ConfigMapSide struct {
	Side
	Inventory ConfigMapInventory
}

// ConfigMapRequest is one comparison. Both inventories must come from the
// same ConfigMapReducer.
type ConfigMapRequest struct {
	Reference ConfigMapSide
	Target    ConfigMapSide
}

var (
	ErrConfigMapRead      = errors.New("invalid ConfigMap read state")
	ErrConfigMapReducer   = errors.New("all ConfigMaps of a comparison must come from one reducer")
	ErrConfigMapNamespace = errors.New("the ConfigMap belongs to another namespace")
)

func (r ConfigMapRequest) validate() error {
	if err := (Request{Reference: r.Reference.Side, Target: r.Target.Side}).validate(); err != nil {
		return err
	}
	var reducer *digestKey
	for _, side := range []ConfigMapSide{r.Reference, r.Target} {
		if err := side.Inventory.validate(); err != nil {
			return err
		}
		for _, item := range side.Inventory.Items {
			cm := item.content.open()
			if cm == nil || (reducer != nil && cm.reducer != reducer) {
				return ErrConfigMapReducer
			}
			reducer = cm.reducer
			if cm.namespace != side.Namespace {
				return fmt.Errorf("%w: got %q, want %q", ErrConfigMapNamespace, cm.namespace, side.Namespace)
			}
		}
	}
	return nil
}

// validate does not repeat an unknown failure in its error: it could be the
// text of a provider error.
func (i ConfigMapInventory) validate() error {
	switch i.State {
	case ConfigMapReadComplete:
		if i.Failure != clusterstate.FailureNone {
			return fmt.Errorf("%w: a complete read has a failure", ErrConfigMapRead)
		}
		return nil
	case ConfigMapReadPartial, ConfigMapReadUnavailable:
	default:
		return fmt.Errorf("%w: the state is missing or unknown", ErrConfigMapRead)
	}
	if i.State == ConfigMapReadUnavailable && len(i.Items) > 0 {
		return fmt.Errorf("%w: an unavailable read has ConfigMaps", ErrConfigMapRead)
	}
	switch i.Failure {
	case clusterstate.FailureCredential, clusterstate.FailureAuthentication, clusterstate.FailurePermission,
		clusterstate.FailureUnreachable, clusterstate.FailureUnknown, FailureReadLimit:
		return nil
	}
	return fmt.Errorf("%w: a read that is not complete needs a known failure category", ErrConfigMapRead)
}

// CompareConfigMaps compares the ConfigMaps of the reference with those of
// the target by exact name. Like Compare it is a pure function: it makes no
// Kubernetes call, keeps and logs nothing, and does not modify its input. It
// fails only for an invalid request; missing evidence is part of the result.
// What a result means is defined in docs/ConfigMap-Comparison.md.
func CompareConfigMaps(req ConfigMapRequest) (*ConfigMapResult, error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	ref, tgt := newConfigMapView(req.Reference), newConfigMapView(req.Target)
	result := &ConfigMapResult{
		Policy:       CurrentConfigMapPolicy,
		Reference:    ref.scope(),
		Target:       tgt.scope(),
		Completeness: readCompleteness(ref.side.Inventory.State, tgt.side.Inventory.State),
		Namespaces:   evidenceFor(clusterstate.ResourceNamespaces, ref.evidence, tgt.evidence),
		Excluded: []ConfigMapExclusion{
			{Name: rootCAConfigMap, Reference: ref.rootCA, Target: tgt.rootCA},
		},
		NotCompared: []Category{CategoryGeneratedMetadata, CategoryLabels},
		ConfigMaps:  make([]ConfigMap, 0, max(len(ref.items), len(tgt.items))),
	}
	match(ref.items, tgt.items, func(i *ReducedConfigMap) string { return i.content.open().name },
		func(name string, r, t []*ReducedConfigMap) {
			row := compareConfigMap(name, r, t, ref, tgt)
			result.Summary.add(&row)
			result.ConfigMaps = append(result.ConfigMaps, row)
		})
	return result, nil
}

func readCompleteness(ref, tgt ConfigMapReadState) Completeness {
	switch {
	case ref == ConfigMapReadUnavailable || tgt == ConfigMapReadUnavailable:
		return CompletenessNone
	case ref == ConfigMapReadComplete && tgt == ConfigMapReadComplete:
		return CompletenessComplete
	}
	return CompletenessPartial
}

// configMapView is one side as the engine reads it.
type configMapView struct {
	side ConfigMapSide
	// evidence is the snapshot's view of the namespace.
	evidence  inventory
	existence NamespaceState
	// items leaves out excluded ConfigMaps.
	items  []ReducedConfigMap
	rootCA Presence
}

func newConfigMapView(side ConfigMapSide) configMapView {
	v := configMapView{side: side, evidence: loadInventory(side.Side), rootCA: PresenceUnknown}
	v.existence = v.namespaceState()
	if v.lacks() {
		v.rootCA = PresenceAbsent
	}
	v.items = slices.DeleteFunc(slices.Clone(side.Inventory.Items), func(i ReducedConfigMap) bool {
		if i.content.open().name != rootCAConfigMap {
			return false
		}
		v.rootCA = PresencePresent
		return true
	})
	return v
}

// namespaceState adds the ConfigMaps read to the snapshot's evidence. An
// object proves its namespace to an identity that may not list namespaces.
// When a current inventory does not list the namespace, the two disagree.
func (v configMapView) namespaceState() NamespaceState {
	if v.evidence.existence == NamespaceExists || len(v.side.Inventory.Items) == 0 {
		return v.evidence.existence
	}
	if v.evidence.health(clusterstate.ResourceNamespaces).Current() {
		return NamespaceUnverified
	}
	return NamespaceExists
}

// lacks reports whether a ConfigMap that was not read is known to be missing.
func (v configMapView) lacks() bool {
	return v.side.Inventory.State == ConfigMapReadComplete && v.existence == NamespaceExists
}

func (v configMapView) scope() ConfigMapScope {
	read := v.side.Inventory
	s := ConfigMapScope{Cluster: v.side.Cluster, Namespace: v.side.Namespace, NamespaceState: v.existence,
		Read: read.State, Failure: read.Failure, ReadAt: read.ReadAt}
	if read.State == ConfigMapReadComplete {
		count := len(v.items)
		s.ConfigMapCount = &count
	}
	return s
}

// sideReasons are the reasons that name a side.
type sideReasons struct {
	partial, unavailable, notFound, unverified, contents Reason
}

var (
	referenceReasons = sideReasons{ReasonReferenceReadPartial, ReasonReferenceReadUnavailable,
		ReasonReferenceNamespaceNotFound, ReasonReferenceNamespaceUnverified, ReasonReferenceContentsNotRead}
	targetReasons = sideReasons{ReasonTargetReadPartial, ReasonTargetReadUnavailable,
		ReasonTargetNamespaceNotFound, ReasonTargetNamespaceUnverified, ReasonTargetContentsNotRead}
)

// unproven says why v cannot show that a ConfigMap is missing.
func (v configMapView) unproven(reasons sideReasons) []ConfigMapGap {
	var gaps []ConfigMapGap
	switch v.side.Inventory.State {
	case ConfigMapReadPartial:
		gaps = append(gaps, ConfigMapGap{Reason: reasons.partial})
	case ConfigMapReadUnavailable:
		gaps = append(gaps, ConfigMapGap{Reason: reasons.unavailable})
	}
	switch v.existence {
	case NamespaceNotFound:
		gaps = append(gaps, ConfigMapGap{Reason: reasons.notFound})
	case NamespaceUnverified:
		gaps = append(gaps, ConfigMapGap{Reason: reasons.unverified})
	}
	return gaps
}

// compareConfigMap compares what the two sides hold under one name.
func compareConfigMap(name string, r, t []*ReducedConfigMap, ref, tgt configMapView) ConfigMap {
	row := ConfigMap{Name: name, Status: ConfigMapNotComparable}
	switch pairing(len(r), len(t), ref.lacks(), tgt.lacks()) {
	case PairingAmbiguous:
		// Nothing tells which one is meant, so none is described.
		row.Gaps = []ConfigMapGap{{Reason: ReasonDuplicateIdentity}}
		return row
	case PairingPaired:
		row.ReferenceKeys = row.countKeys(r[0].content.open(), referenceReasons)
		row.TargetKeys = row.countKeys(t[0].content.open(), targetReasons)
		row.compareContents(r[0].content.open(), t[0].content.open())
		return row
	case PairingReferenceOnly:
		row.Status = ConfigMapReferenceOnly
	case PairingTargetOnly:
		row.Status = ConfigMapTargetOnly
	}
	// Only the side without the ConfigMap has to prove anything.
	if len(r) > 0 {
		row.ReferenceKeys = row.countKeys(r[0].content.open(), referenceReasons)
		row.Gaps = append(row.Gaps, tgt.unproven(targetReasons)...)
	} else {
		row.TargetKeys = row.countKeys(t[0].content.open(), targetReasons)
		row.Gaps = append(row.Gaps, ref.unproven(referenceReasons)...)
	}
	return row
}

func (row *ConfigMap) countKeys(cm *reducedConfigMap, reasons sideReasons) *int {
	if cm.unread {
		row.Gaps = append(row.Gaps, ConfigMapGap{Reason: reasons.contents})
		return nil
	}
	count := len(cm.keys)
	return &count
}
