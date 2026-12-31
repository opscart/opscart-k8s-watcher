package compare

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// HealthStatus compares two health states. Same does not mean healthy.
type HealthStatus string

const (
	HealthSame      HealthStatus = "same"
	HealthDifferent HealthStatus = "different"
	// HealthUnknown: a side has no usable status, or no workload.
	HealthUnknown HealthStatus = "unknown"
)

// HealthState is what one workload's controller status says about it now.
type HealthState string

const (
	// StateReady: the current specification is rolled out, as far as its
	// strategy asks, and every desired Pod is ready and available.
	StateReady HealthState = "ready"
	// StateProgressing: the controller is still rolling out or scaling, or
	// ready Pods have not been ready for the minimum time yet.
	StateProgressing HealthState = "progressing"
	// StateDegraded: some desired Pods are ready, or an update is stuck.
	StateDegraded HealthState = "degraded"
	// StateDown: Pods are desired, none is ready, and nothing shows that a
	// rollout is under way.
	StateDown         HealthState = "down"
	StateScaledToZero HealthState = "scaled-to-zero"
	// StateNoEligibleNodes: a DaemonSet that no node should run. Nobody
	// scaled it down.
	StateNoEligibleNodes HealthState = "no-eligible-nodes"
	StateUnknown         HealthState = "unknown"
)

// HealthReason explains a state that the counts alone do not.
type HealthReason string

const (
	// HealthInventoryNotCurrent: the status is only last known, so it is not
	// reported.
	HealthInventoryNotCurrent HealthReason = "inventory-not-current"
	// HealthSpecNotObserved: the counts describe an older specification.
	HealthSpecNotObserved  HealthReason = "specification-not-observed"
	HealthDeadlineExceeded HealthReason = "progress-deadline-exceeded"
	HealthRolloutPaused    HealthReason = "rollout-paused"
)

// Health is independent of configuration. A side is nil when the workload
// is not there.
type Health struct {
	Status    HealthStatus `json:"status"`
	Reference *SideHealth  `json:"reference,omitempty"`
	Target    *SideHealth  `json:"target,omitempty"`
}

type SideHealth struct {
	State  HealthState  `json:"state"`
	Reason HealthReason `json:"reason,omitempty"`
	// Counts is nil when the inventory is not current.
	Counts *HealthCounts `json:"counts,omitempty"`
}

// HealthCounts are the controller's own numbers. For a DaemonSet Desired is
// the number of eligible nodes, which is not configuration.
type HealthCounts struct {
	Desired     int32 `json:"desired"`
	Ready       int32 `json:"ready"`
	Available   int32 `json:"available"`
	Updated     int32 `json:"updated"`
	Unavailable int32 `json:"unavailable"`
	// Scheduled is set for DaemonSets only.
	Scheduled int32 `json:"scheduled,omitempty"`
}

func compareHealth(ref, tgt *workload, evidence Evidence) Health {
	h := Health{Status: HealthUnknown}
	if ref != nil {
		h.Reference = sideHealth(ref, evidence.Reference)
	}
	if tgt != nil {
		h.Target = sideHealth(tgt, evidence.Target)
	}
	if h.Reference == nil || h.Target == nil || h.Reference.State == StateUnknown || h.Target.State == StateUnknown {
		return h
	}
	h.Status = HealthDifferent
	if h.Reference.State == h.Target.State {
		h.Status = HealthSame
	}
	return h
}

func sideHealth(w *workload, evidence SideEvidence) *SideHealth {
	if !evidence.current() {
		return &SideHealth{State: StateUnknown, Reason: HealthInventoryNotCurrent}
	}
	switch {
	case w.deployment != nil:
		return deploymentHealth(w.deployment, w.replicas())
	case w.statefulSet != nil:
		return statefulSetHealth(w.statefulSet, w.replicas())
	}
	return daemonSetHealth(w.daemonSet)
}

// rollout is what the kinds' statuses have in common.
type rollout struct {
	counts HealthCounts
	// observed: the controller has seen the current specification.
	observed bool
	// remaining: Pods still have to be updated, created or removed.
	remaining bool
	// zero is the state of a workload that wants no Pods.
	zero HealthState
	// reason explains why the rollout does not move, if it does not.
	reason HealthReason
}

func (r rollout) classify() *SideHealth {
	h := &SideHealth{Counts: &r.counts, Reason: r.reason}
	switch {
	case !r.observed:
		h.State, h.Reason = StateUnknown, HealthSpecNotObserved
	case r.reason == HealthDeadlineExceeded && r.counts.Ready == 0 && r.counts.Desired > 0:
		h.State = StateDown
	case r.reason == HealthDeadlineExceeded:
		h.State = StateDegraded
	case r.remaining:
		h.State = StateProgressing
	case r.counts.Desired == 0:
		h.State, h.Reason = r.zero, ""
	case r.counts.Ready >= r.counts.Desired && r.counts.Available >= r.counts.Desired:
		h.State, h.Reason = StateReady, ""
	case r.counts.Ready >= r.counts.Desired:
		h.State = StateProgressing
	case r.counts.Ready == 0:
		h.State = StateDown
	default:
		h.State = StateDegraded
	}
	return h
}

func deploymentHealth(d *appsv1.Deployment, desired int32) *SideHealth {
	s := &d.Status
	r := rollout{
		counts: HealthCounts{Desired: desired, Ready: s.ReadyReplicas, Available: s.AvailableReplicas,
			Updated: s.UpdatedReplicas, Unavailable: s.UnavailableReplicas},
		observed: s.ObservedGeneration >= d.Generation,
		// Replicas beyond the updated ones belong to an old revision or to a
		// scale-down.
		remaining: s.UpdatedReplicas < desired || s.Replicas > s.UpdatedReplicas || s.Replicas > desired,
		zero:      StateScaledToZero,
	}
	for _, c := range s.Conditions {
		if c.Type != appsv1.DeploymentProgressing {
			continue
		}
		switch {
		case c.Status == corev1.ConditionFalse && c.Reason == "ProgressDeadlineExceeded":
			r.reason = HealthDeadlineExceeded
		case c.Status == corev1.ConditionTrue && c.Reason != "NewReplicaSetAvailable" && s.AvailableReplicas < desired:
			// All Pods exist, and the controller is still waiting for them.
			r.remaining = true
		}
	}
	if d.Spec.Paused && r.remaining && r.reason == "" {
		r.reason = HealthRolloutPaused
	}
	return r.classify()
}

func statefulSetHealth(s *appsv1.StatefulSet, desired int32) *SideHealth {
	st := &s.Status
	r := rollout{
		counts: HealthCounts{Desired: desired, Ready: st.ReadyReplicas, Available: st.AvailableReplicas,
			Updated: st.UpdatedReplicas, Unavailable: max(0, desired-st.AvailableReplicas)},
		observed:  st.ObservedGeneration >= s.Generation,
		remaining: st.Replicas > desired,
		zero:      StateScaledToZero,
	}
	// With OnDelete nothing is rolled out by the controller, and Pods below
	// the partition keep the old revision on purpose.
	if s.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType && st.UpdateRevision != st.CurrentRevision {
		var partition int32
		if u := s.Spec.UpdateStrategy.RollingUpdate; u != nil && u.Partition != nil {
			partition = *u.Partition
		}
		r.remaining = r.remaining || st.UpdatedReplicas < desired-partition
	}
	return r.classify()
}

func daemonSetHealth(d *appsv1.DaemonSet) *SideHealth {
	s := &d.Status
	return rollout{
		counts: HealthCounts{Desired: s.DesiredNumberScheduled, Ready: s.NumberReady, Available: s.NumberAvailable,
			Updated: s.UpdatedNumberScheduled, Unavailable: s.NumberUnavailable, Scheduled: s.CurrentNumberScheduled},
		observed: s.ObservedGeneration >= d.Generation,
		remaining: d.Spec.UpdateStrategy.Type != appsv1.OnDeleteDaemonSetStrategyType &&
			s.UpdatedNumberScheduled < s.DesiredNumberScheduled,
		zero: StateNoEligibleNodes,
	}.classify()
}
