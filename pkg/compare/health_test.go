package compare

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// running is a Deployment whose rollout is finished with ready of n Pods.
func running(n, ready int32, edit ...func(*appsv1.Deployment)) *appsv1.Deployment {
	return deployment("", "api", append([]func(*appsv1.Deployment){func(d *appsv1.Deployment) {
		d.Generation = 4
		d.Spec.Replicas = ptr(n)
		d.Status = appsv1.DeploymentStatus{ObservedGeneration: 4, Replicas: n, UpdatedReplicas: n, ReadyReplicas: ready,
			AvailableReplicas: ready, UnavailableReplicas: n - ready}
	}}, edit...)...)
}

func progressing(status corev1.ConditionStatus, reason string) func(*appsv1.Deployment) {
	return func(d *appsv1.Deployment) {
		d.Status.Conditions = []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: status, Reason: reason}}
	}
}

func TestDeploymentHealth(t *testing.T) {
	rolling := func(d *appsv1.Deployment) { d.Status.UpdatedReplicas = 1; d.Status.Replicas = 4 }
	for _, tt := range []struct {
		name   string
		d      *appsv1.Deployment
		want   HealthState
		reason HealthReason
	}{
		{"ready", running(3, 3), StateReady, ""},
		{"some ready", running(3, 1), StateDegraded, ""},
		{"none ready", running(3, 0), StateDown, ""},
		{"none ready after a finished rollout", running(3, 0, progressing(corev1.ConditionTrue, "NewReplicaSetAvailable")), StateDown, ""},
		{"none ready during a rollout", running(3, 0, progressing(corev1.ConditionTrue, "ReplicaSetUpdated")), StateProgressing, ""},
		{"stuck with none ready", running(3, 0, progressing(corev1.ConditionFalse, "ProgressDeadlineExceeded")), StateDown, HealthDeadlineExceeded},
		{"stuck update behind ready Pods", running(3, 3, rolling, progressing(corev1.ConditionFalse, "ProgressDeadlineExceeded")), StateDegraded, HealthDeadlineExceeded},
		{"rolling with every old Pod ready", running(3, 3, rolling), StateProgressing, ""},
		{"paused halfway", running(3, 3, rolling, func(d *appsv1.Deployment) { d.Spec.Paused = true }), StateProgressing, HealthRolloutPaused},
		{"paused and finished", running(3, 3, func(d *appsv1.Deployment) { d.Spec.Paused = true }), StateReady, ""},
		{"specification not observed", running(3, 3, func(d *appsv1.Deployment) { d.Generation = 5 }), StateUnknown, HealthSpecNotObserved},
		{"ready but not yet available", running(3, 3, func(d *appsv1.Deployment) { d.Status.AvailableReplicas = 1 }), StateProgressing, ""},
		{"scaled to zero", running(0, 0), StateScaledToZero, ""},
		{"scaling to zero", running(0, 0, func(d *appsv1.Deployment) { d.Status.Replicas = 2 }), StateProgressing, ""},
	} {
		h := deploymentHealth(tt.d, *tt.d.Spec.Replicas)
		if h.State != tt.want || h.Reason != tt.reason {
			t.Errorf("%s = %s %q, want %s %q", tt.name, h.State, h.Reason, tt.want, tt.reason)
		}
	}
}

func TestStatefulSetHealth(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*appsv1.StatefulSet)
		want HealthState
	}{
		{"ready", func(*appsv1.StatefulSet) {}, StateReady},
		{"one Pod failing", func(s *appsv1.StatefulSet) { s.Status.ReadyReplicas, s.Status.AvailableReplicas = 2, 2 }, StateDegraded},
		{"rolling", func(s *appsv1.StatefulSet) { s.Status.UpdateRevision, s.Status.UpdatedReplicas = "r2", 1 }, StateProgressing},
		{"partition reached", func(s *appsv1.StatefulSet) {
			s.Spec.UpdateStrategy.RollingUpdate.Partition = ptr(int32(2))
			s.Status.UpdateRevision, s.Status.UpdatedReplicas = "r2", 1
		}, StateReady},
		{"on delete", func(s *appsv1.StatefulSet) {
			s.Spec.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}
			s.Status.UpdateRevision, s.Status.UpdatedReplicas = "r2", 0
		}, StateReady},
		{"specification not observed", func(s *appsv1.StatefulSet) { s.Generation = 2 }, StateUnknown},
		{"scaled to zero", func(s *appsv1.StatefulSet) { s.Spec.Replicas = ptr(int32(0)); s.Status = appsv1.StatefulSetStatus{} }, StateScaledToZero},
	} {
		s := statefulSet("dev", "db", tt.edit)
		if h := statefulSetHealth(s, *s.Spec.Replicas); h.State != tt.want {
			t.Errorf("%s = %s, want %s", tt.name, h.State, tt.want)
		}
	}
}

func TestDaemonSetHealth(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*appsv1.DaemonSet)
		want HealthState
	}{
		{"ready", func(*appsv1.DaemonSet) {}, StateReady},
		{"no node selected", func(d *appsv1.DaemonSet) { d.Status = appsv1.DaemonSetStatus{} }, StateNoEligibleNodes},
		{"one node failing", func(d *appsv1.DaemonSet) { d.Status.NumberReady, d.Status.NumberAvailable = 3, 3 }, StateDegraded},
		{"rolling", func(d *appsv1.DaemonSet) { d.Status.UpdatedNumberScheduled = 1 }, StateProgressing},
		{"on delete", func(d *appsv1.DaemonSet) {
			d.Spec.UpdateStrategy = appsv1.DaemonSetUpdateStrategy{Type: appsv1.OnDeleteDaemonSetStrategyType}
			d.Status.UpdatedNumberScheduled = 0
		}, StateReady},
		{"specification not observed", func(d *appsv1.DaemonSet) { d.Generation = 1 }, StateUnknown},
	} {
		if h := daemonSetHealth(daemonSet("dev", "agent", tt.edit)); h.State != tt.want {
			t.Errorf("%s = %s, want %s", tt.name, h.State, tt.want)
		}
	}
}

func TestHealthComparison(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ref, tgt any
		want     HealthStatus
		state    HealthState // of the target
	}{
		{"3/3 and 10/10", running(3, 3), running(10, 10), HealthSame, StateReady},
		{"3/3 and 1/3", running(3, 3), running(3, 1), HealthDifferent, StateDegraded},
		{"0/0 and 0/0", running(0, 0), running(0, 0), HealthSame, StateScaledToZero},
		{"0/3 and 0/3", running(3, 0), running(3, 0), HealthSame, StateDown},
		{"not observed", running(3, 3), running(3, 3, func(d *appsv1.Deployment) { d.Generation = 9 }), HealthUnknown, StateUnknown},
		{"DaemonSets on 4 and 9 nodes", daemonSet("", "a"), daemonSet("", "a", func(d *appsv1.DaemonSet) {
			d.Status = appsv1.DaemonSetStatus{DesiredNumberScheduled: 9, CurrentNumberScheduled: 9, UpdatedNumberScheduled: 9, NumberReady: 9, NumberAvailable: 9}
		}), HealthSame, StateReady},
	} {
		w := pairOf(t, tt.ref, tt.tgt)
		if w.Health.Status != tt.want || w.Health.Target.State != tt.state {
			t.Errorf("%s = %s (target %s), want %s (%s)", tt.name, w.Health.Status, w.Health.Target.State, tt.want, tt.state)
		}
		if w.Kind == DaemonSet && w.Configuration != ConfigurationMatch {
			t.Errorf("%s: node counts became drift: %+v", tt.name, w.Differences)
		}
	}
}

// Health and configuration are separate findings in both directions.
func TestHealthIsIndependentOfConfiguration(t *testing.T) {
	w := pairOf(t, running(3, 3), running(3, 0))
	if w.Configuration != ConfigurationMatch || w.Health.Status != HealthDifferent {
		t.Errorf("same configuration: %s, health %s", w.Configuration, w.Health.Status)
	}
	w = pairOf(t, running(3, 3), running(3, 3, func(d *appsv1.Deployment) { d.Spec.MinReadySeconds = 30 }))
	if w.Configuration != ConfigurationDifferent || w.Health.Status != HealthSame {
		t.Errorf("same health: %s, health %s", w.Configuration, w.Health.Status)
	}
}

func TestOneSidedRowKeepsItsOwnHealth(t *testing.T) {
	snap := snapshot("c1", []any{deployment("dev", "api")})
	w := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)}).Workloads[0]
	if w.Health.Status != HealthUnknown || w.Health.Target != nil || w.Health.Reference.State != StateReady || w.Health.Reference.Counts.Ready != 3 {
		t.Errorf("health = %+v", w.Health)
	}
}
