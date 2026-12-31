package compare

import (
	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// strategy compares the controller settings of one kind. Parameters of a
// rolling update are compared only when both sides use the same strategy:
// another type is one difference.
func (c *comparer) strategy(ref, tgt *workload) {
	switch {
	case ref.deployment != nil:
		c.deploymentStrategy(&ref.deployment.Spec, &tgt.deployment.Spec)
	case ref.statefulSet != nil:
		c.statefulSetStrategy(&ref.statefulSet.Spec, &tgt.statefulSet.Spec)
	case ref.daemonSet != nil:
		c.daemonSetStrategy(&ref.daemonSet.Spec, &tgt.daemonSet.Spec)
	}
}

func (c *comparer) amount(id FieldID, ref, tgt *intstr.IntOrString) {
	optional(c, id, Location{}, ref, tgt, formatAmount)
}

func (c *comparer) deploymentStrategy(ref, tgt *appsv1.DeploymentSpec) {
	at := Location{}
	c.text(FieldStrategyType, at, string(ref.Strategy.Type), string(tgt.Strategy.Type))
	if ref.Strategy.Type == tgt.Strategy.Type {
		var r, t appsv1.RollingUpdateDeployment
		if ref.Strategy.RollingUpdate != nil {
			r = *ref.Strategy.RollingUpdate
		}
		if tgt.Strategy.RollingUpdate != nil {
			t = *tgt.Strategy.RollingUpdate
		}
		c.amount(FieldStrategyMaxSurge, r.MaxSurge, t.MaxSurge)
		c.amount(FieldStrategyMaxUnavailable, r.MaxUnavailable, t.MaxUnavailable)
	}
	c.number(FieldStrategyMinReadySeconds, at, ref.MinReadySeconds, tgt.MinReadySeconds)
	optional(c, FieldStrategyProgressDeadline, at, ref.ProgressDeadlineSeconds, tgt.ProgressDeadlineSeconds, formatInt32)
	optional(c, FieldStrategyRevisionHistory, at, ref.RevisionHistoryLimit, tgt.RevisionHistoryLimit, formatInt32)
	c.flag(FieldStrategyPaused, at, ref.Paused, tgt.Paused)
}

func (c *comparer) statefulSetStrategy(ref, tgt *appsv1.StatefulSetSpec) {
	at := Location{}
	if len(ref.VolumeClaimTemplates)+len(tgt.VolumeClaimTemplates) > 0 {
		c.limit(CategoryClaimTemplates)
	}
	c.text(FieldStatefulSetServiceName, at, ref.ServiceName, tgt.ServiceName)
	c.text(FieldStatefulSetPodManagement, at, string(ref.PodManagementPolicy), string(tgt.PodManagementPolicy))
	c.text(FieldStrategyType, at, string(ref.UpdateStrategy.Type), string(tgt.UpdateStrategy.Type))
	if ref.UpdateStrategy.Type == tgt.UpdateStrategy.Type {
		var r, t appsv1.RollingUpdateStatefulSetStrategy
		if ref.UpdateStrategy.RollingUpdate != nil {
			r = *ref.UpdateStrategy.RollingUpdate
		}
		if tgt.UpdateStrategy.RollingUpdate != nil {
			t = *tgt.UpdateStrategy.RollingUpdate
		}
		optional(c, FieldStrategyPartition, at, r.Partition, t.Partition, formatInt32)
		c.amount(FieldStrategyMaxUnavailable, r.MaxUnavailable, t.MaxUnavailable)
	}
	c.number(FieldStrategyMinReadySeconds, at, ref.MinReadySeconds, tgt.MinReadySeconds)
	optional(c, FieldStrategyRevisionHistory, at, ref.RevisionHistoryLimit, tgt.RevisionHistoryLimit, formatInt32)
}

func (c *comparer) daemonSetStrategy(ref, tgt *appsv1.DaemonSetSpec) {
	at := Location{}
	c.text(FieldStrategyType, at, string(ref.UpdateStrategy.Type), string(tgt.UpdateStrategy.Type))
	if ref.UpdateStrategy.Type == tgt.UpdateStrategy.Type {
		var r, t appsv1.RollingUpdateDaemonSet
		if ref.UpdateStrategy.RollingUpdate != nil {
			r = *ref.UpdateStrategy.RollingUpdate
		}
		if tgt.UpdateStrategy.RollingUpdate != nil {
			t = *tgt.UpdateStrategy.RollingUpdate
		}
		c.amount(FieldStrategyMaxSurge, r.MaxSurge, t.MaxSurge)
		c.amount(FieldStrategyMaxUnavailable, r.MaxUnavailable, t.MaxUnavailable)
	}
	c.number(FieldStrategyMinReadySeconds, at, ref.MinReadySeconds, tgt.MinReadySeconds)
	optional(c, FieldStrategyRevisionHistory, at, ref.RevisionHistoryLimit, tgt.RevisionHistoryLimit, formatInt32)
}
