package compare

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
)

func TestReplicasBelongToTheAutoscalerThatOwnsThem(t *testing.T) {
	scaled := func(n int32) *appsv1.Deployment {
		return deployment("", "api", func(d *appsv1.Deployment) { d.Spec.Replicas = ptr(n) })
	}
	own := func(ns string) any { return hpa(ns, "apps/v1", "Deployment", "api") }
	for _, tt := range []struct {
		name   string
		extra  []any
		want   []FieldID
		reason Reason
		modes  [2]ScalingMode
	}{
		{"nobody", nil, []FieldID{FieldScalingReplicas}, "", [2]ScalingMode{ScalingStatic, ScalingStatic}},
		{"both", []any{own("dev"), own("qe")}, nil, "", [2]ScalingMode{ScalingHPA, ScalingHPA}},
		{"one", []any{own("dev")}, []FieldID{FieldScalingMode}, "", [2]ScalingMode{ScalingHPA, ScalingStatic}},
		{"two on one workload", []any{own("dev"), own("dev"), own("qe")}, nil, ReasonHPAAmbiguous, [2]ScalingMode{ScalingAmbiguous, ScalingHPA}},
		{"no API group", []any{own("dev"), hpa("qe", "", "Deployment", "api")}, nil, ReasonHPAAmbiguous, [2]ScalingMode{ScalingHPA, ScalingAmbiguous}},
		{"other group", []any{hpa("dev", "example.com/v1", "Deployment", "api")}, []FieldID{FieldScalingReplicas}, "", [2]ScalingMode{ScalingStatic, ScalingStatic}},
		{"other kind", []any{hpa("dev", "apps/v1", "StatefulSet", "api")}, []FieldID{FieldScalingReplicas}, "", [2]ScalingMode{ScalingStatic, ScalingStatic}},
		{"other name", []any{hpa("dev", "apps/v1", "Deployment", "web")}, []FieldID{FieldScalingReplicas}, "", [2]ScalingMode{ScalingStatic, ScalingStatic}},
		{"other namespace", []any{hpa("prod", "apps/v1", "Deployment", "api")}, []FieldID{FieldScalingReplicas}, "", [2]ScalingMode{ScalingStatic, ScalingStatic}},
	} {
		w := pairOf(t, scaled(3), scaled(7), tt.extra...)
		wantFields(t, tt.name, w, tt.want...)
		if got := [2]ScalingMode{w.Scaling.Reference.Mode, w.Scaling.Target.Mode}; got != tt.modes {
			t.Errorf("%s: modes = %v, want %v", tt.name, got, tt.modes)
		}
		if w.Scaling.Reference.Replicas != 3 || w.Scaling.Target.Replicas != 7 {
			t.Errorf("%s: replicas %+v must stay visible as information", tt.name, w.Scaling)
		}
		if tt.reason != "" && (w.Configuration != ConfigurationIncomplete || w.Unavailable[0].Reason != tt.reason) {
			t.Errorf("%s: %s %+v", tt.name, w.Configuration, w.Unavailable)
		}
		autoscaled := tt.modes[0] != ScalingStatic || tt.modes[1] != ScalingStatic
		if limited := len(w.Coverage.Limitations) == 1 && w.Coverage.Limitations[0] == CategoryHPA; limited != autoscaled {
			t.Errorf("%s: limitations = %v: the autoscaler's own settings were not compared", tt.name, w.Coverage.Limitations)
		}
	}
}

// Without current autoscaler evidence neither equal nor different counts say
// anything about drift.
func TestUnknownAutoscalersProveNoReplicaDrift(t *testing.T) {
	const kind = clusterstate.ResourceHorizontalPodAutoscalers
	for _, a := range []clusterstate.Availability{clusterstate.AvailabilityStale, clusterstate.AvailabilityRecovering,
		clusterstate.AvailabilityPending, clusterstate.AvailabilityUnavailable, clusterstate.AvailabilityNotCollected} {
		for _, replicas := range []int32{3, 7} {
			ref := snapshot("c1", []any{deployment("shop", "api"), daemonSet("shop", "agent")})
			tgt := snapshot("c2", []any{deployment("shop", "api", func(d *appsv1.Deployment) { d.Spec.Replicas = ptr(replicas) }), daemonSet("shop", "agent")},
				availability(kind, a, clusterstate.FailureNone))
			r := mustCompare(t, Request{Reference: side("c1", "shop", ref), Target: side("c2", "shop", tgt)})
			w := r.Workloads[0]
			if w.Configuration != ConfigurationIncomplete || len(w.Unavailable) != 1 || w.Unavailable[0].Reason != ReasonHPANotCurrent ||
				w.Scaling.Target.Mode != ScalingUnknown {
				t.Errorf("%s, %d replicas: %s %+v", a, replicas, w.Configuration, w.Unavailable)
			}
			if agent := r.Workloads[1]; agent.Configuration != ConfigurationMatch || agent.Scaling != nil {
				t.Errorf("%s: a DaemonSet depends on autoscalers: %+v", a, agent)
			}
		}
	}
}

func TestOmittedReplicasAreOne(t *testing.T) {
	count := func(n *int32) *appsv1.StatefulSet {
		return statefulSet("", "db", func(s *appsv1.StatefulSet) { s.Spec.Replicas = n })
	}
	wantFields(t, "omitted", pairOf(t, count(nil), count(ptr(int32(1)))))
	wantFields(t, "zero", pairOf(t, count(nil), count(ptr(int32(0)))), FieldScalingReplicas)
}
