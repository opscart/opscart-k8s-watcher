package clusterstate

import (
	"maps"
	"time"
)

// Availability says what one resource kind's inventory in a snapshot can be
// used for. It is separate from AcquisitionState, which answers for every
// required kind at once.
type Availability string

const (
	// AvailabilityNotCollected: this cluster's acquisition does not watch
	// the kind, so its absence from a snapshot says nothing.
	AvailabilityNotCollected Availability = "NOT_COLLECTED"
	// AvailabilityPending: the first inventory has not finished loading and
	// no failure is known.
	AvailabilityPending Availability = "PENDING"
	// AvailabilityUnavailable: acquisition is failing and no complete
	// inventory was ever loaded.
	AvailabilityUnavailable Availability = "UNAVAILABLE"
	// AvailabilityStale: acquisition is failing; the inventory is the last
	// one known before that.
	AvailabilityStale Availability = "STALE"
	// AvailabilityRecovering: missed changes may not have arrived yet.
	// Acquisition works again, or its watch was interrupted or refused too
	// briefly to count as failing.
	AvailabilityRecovering Availability = "RECOVERING"
	// AvailabilityCurrent: the inventory is complete, no failure is known,
	// and after an earlier one the kind has proven that it caught up. It may
	// be empty.
	AvailabilityCurrent Availability = "CURRENT"
)

// Failure is a sanitized category for why acquisition is failing. Raw errors
// can carry endpoints, identities or provider text, so they are classified at
// the source (pkg/acquisition) and never stored or displayed.
type Failure string

const (
	FailureNone           Failure = ""
	FailureCredential     Failure = "credential-unavailable"
	FailureAuthentication Failure = "authentication-failed"
	FailurePermission     Failure = "permission-denied"
	FailureUnreachable    Failure = "unreachable"
	FailureUnknown        Failure = "unknown"
)

// KindHealth is one resource kind's availability in one snapshot. The zero
// value is not meaningful; ClusterSnapshot.KindHealth returns
// AvailabilityNotCollected for a kind nobody registered.
type KindHealth struct {
	Availability Availability
	// Failure is set only for AvailabilityUnavailable and AvailabilityStale.
	Failure Failure
	// Since is when the kind entered Availability. For AvailabilityStale it
	// is when the failure was recognized; the data can be older than that by
	// the acquisition layer's detection bound.
	Since time.Time
}

// Current reports whether an object missing from the inventory is evidence
// that the cluster does not have it. Nothing else in a snapshot is: a nil or
// empty slice can equally mean the kind was never loaded.
func (h KindHealth) Current() bool { return h.Availability == AvailabilityCurrent }

// HasInventory reports whether the snapshot holds a complete inventory for
// the kind, current or last known.
func (h KindHealth) HasInventory() bool {
	switch h.Availability {
	case AvailabilityCurrent, AvailabilityRecovering, AvailabilityStale:
		return true
	}
	return false
}

// SetKindHealth records one kind's availability for the next published
// snapshot and reports whether it changed. Set AvailabilityCurrent only after
// Update has stored the inventory it describes: snapshots copy both under one
// lock, so no snapshot can then pair it with older data.
func (s *ClusterState) SetKindHealth(kind ResourceKind, availability Availability, failure Failure) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	health, known := s.kindHealth[kind]
	if known && health.Availability == availability && health.Failure == failure {
		return false
	}
	if health.Availability != availability {
		health.Since = time.Now()
	}
	health.Availability, health.Failure = availability, failure
	// Published snapshots share this map, so a change replaces it. Changes
	// are rare; publications are not.
	next := maps.Clone(s.kindHealth)
	if next == nil {
		next = make(map[ResourceKind]KindHealth)
	}
	next[kind] = health
	s.kindHealth = next
	return true
}

// KindHealth returns kind's availability in this snapshot. It describes
// exactly the inventory Resources returns. Another snapshot of the same
// generation can differ (see PublishQuietly).
func (s *ClusterSnapshot) KindHealth(kind ResourceKind) KindHealth {
	if health, ok := s.kindHealth[kind]; ok {
		return health
	}
	return KindHealth{Availability: AvailabilityNotCollected}
}
