package compare

import (
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
)

// ScalingMode says what owns a workload's replica count.
type ScalingMode string

const (
	ScalingStatic ScalingMode = "static"
	// ScalingHPA: one HorizontalPodAutoscaler names the workload as its
	// target. That is configuration; it does not show that autoscaling works.
	ScalingHPA ScalingMode = "autoscaled"
	// ScalingUnknown: the autoscalers' inventory is not current.
	ScalingUnknown ScalingMode = "unknown"
	// ScalingAmbiguous: several autoscalers name the workload, or one names
	// its kind and name without an API group.
	ScalingAmbiguous ScalingMode = "ambiguous"
)

// Scaling is both sides' replica ownership and declared count. When an
// autoscaler owns the count, its value is operational and not drift.
type Scaling struct {
	Reference SideScaling `json:"reference"`
	Target    SideScaling `json:"target"`
}

type SideScaling struct {
	Mode     ScalingMode `json:"mode"`
	Replicas int32       `json:"replicas"`
}

type hpaTarget struct {
	kind Kind
	name string
}

type hpaCount struct{ exact, groupless int }

// indexHPAs counts the namespace's autoscalers by the workload they target,
// in one pass.
func indexHPAs(namespace string, hpas []*autoscalingv2.HorizontalPodAutoscaler) map[hpaTarget]hpaCount {
	index := make(map[hpaTarget]hpaCount)
	for _, hpa := range hpas {
		if hpa == nil || hpa.Namespace != namespace {
			continue
		}
		target := hpa.Spec.ScaleTargetRef
		kind := Kind(target.Kind)
		if !kind.scalable() {
			continue
		}
		key := hpaTarget{kind, target.Name}
		count := index[key]
		// An unreadable apiVersion names no known group. Another group can
		// have a kind of the same name, which is not this workload.
		switch version, err := schema.ParseGroupVersion(target.APIVersion); {
		case target.APIVersion == "" || err != nil:
			count.groupless++
		case version.Group == "apps":
			count.exact++
		default:
			continue
		}
		index[key] = count
	}
	return index
}

// scaling describes one side of a paired workload.
func (i inventory) scaling(kind Kind, w *workload) SideScaling {
	s := SideScaling{Mode: ScalingUnknown, Replicas: w.replicas()}
	if !i.health(clusterstate.ResourceHorizontalPodAutoscalers).Current() {
		return s
	}
	switch count := i.hpas[hpaTarget{kind, w.name}]; {
	case count == hpaCount{}:
		s.Mode = ScalingStatic
	case count == hpaCount{exact: 1}:
		s.Mode = ScalingHPA
	default:
		s.Mode = ScalingAmbiguous
	}
	return s
}

// replicas returns the declared count of a scalable workload. Kubernetes
// defines an omitted count as 1.
func (w *workload) replicas() int32 {
	var n *int32
	switch {
	case w.deployment != nil:
		n = w.deployment.Spec.Replicas
	case w.statefulSet != nil:
		n = w.statefulSet.Spec.Replicas
	}
	if n == nil {
		return 1
	}
	return *n
}

// scaling compares replica counts only when both sides are known to be
// static. Everything else is decided by who owns the count.
func (c *comparer) scaling(ref, tgt SideScaling) {
	c.row.Scaling = &Scaling{Reference: ref, Target: tgt}
	at := Location{}
	for _, s := range []SideScaling{ref, tgt} {
		if s.Mode == ScalingHPA || s.Mode == ScalingAmbiguous {
			c.limit(CategoryHPA)
		}
	}
	switch {
	case ref.Mode == ScalingUnknown || tgt.Mode == ScalingUnknown:
		c.unavailable(FieldScalingMode, at, ReasonHPANotCurrent)
	case ref.Mode == ScalingAmbiguous || tgt.Mode == ScalingAmbiguous:
		c.unavailable(FieldScalingMode, at, ReasonHPAAmbiguous)
	default:
		c.text(FieldScalingMode, at, string(ref.Mode), string(tgt.Mode))
		if ref.Mode == ScalingStatic && tgt.Mode == ScalingStatic {
			c.number(FieldScalingReplicas, at, ref.Replicas, tgt.Replicas)
		}
	}
}
