package ownership

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func controllerRef(kind, name, uid string) metav1.OwnerReference {
	controller := true
	return metav1.OwnerReference{Kind: kind, Name: name, UID: types.UID(uid), Controller: &controller}
}

func pod(namespace, name, uid string, refs ...metav1.OwnerReference) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(uid), OwnerReferences: refs}}
}

func replicaSet(namespace, name, uid string, refs ...metav1.OwnerReference) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(uid), OwnerReferences: refs}}
}

func job(namespace, name, uid string, refs ...metav1.OwnerReference) *batchv1.Job {
	return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID(uid), OwnerReferences: refs}}
}

func expectIdentity(t *testing.T, got Identity, kind, name string, evidence Evidence) {
	t.Helper()
	if got.Kind != kind || got.Name != name || got.Evidence != evidence {
		t.Fatalf("identity = %s/%s (%s, gap %q), want %s/%s (%s)", got.Kind, got.Name, got.Evidence, got.Gap, kind, name, evidence)
	}
}

// labIndex holds a real Deployment "trace-lab" and a CronJob run, so
// standalone pods that share their names' prefixes have something to be
// wrongly merged with.
func labIndex() *Index {
	return NewIndex(
		[]*appsv1.ReplicaSet{
			replicaSet("lab", "trace-lab-5b7bdb96df", "rs-1", controllerRef("Deployment", "trace-lab", "deploy-1")),
			replicaSet("lab", "trace-lab-747697fdf7", "rs-2", controllerRef("Deployment", "trace-lab", "deploy-1")),
			replicaSet("lab", "bare-rs", "rs-bare"),
			replicaSet("lab", "rollout-6d8f7c9b5", "rs-rollout", controllerRef("Rollout", "rollout", "ro-1")),
		},
		[]*batchv1.Job{
			job("lab", "backup-29123456", "job-1", controllerRef("CronJob", "backup", "cj-1")),
			job("lab", "migrate", "job-2"),
		},
	)
}

func TestResolveStandalonePods(t *testing.T) {
	x := labIndex()
	for _, tc := range []struct{ name, pod string }{
		{"numeric suffix", "trace-lab-1796224596"},
		{"deployment-like hash suffix", "trace-lab-5b7bdb96df-c74j4"},
		{"no suffix", "missing-pvc-lab"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := x.Resolve(pod("lab", tc.pod, "uid-"+tc.pod))
			expectIdentity(t, got, KindPod, tc.pod, Standalone)
			if got.UID != "uid-"+tc.pod || !got.Standalone() || !got.Verified() {
				t.Fatalf("standalone identity lost the pod UID or flags: %+v", got)
			}
		})
	}
}

func TestResolveStandalonePodsSharingAPrefixStayDistinct(t *testing.T) {
	x := labIndex()
	a := x.Resolve(pod("lab", "trace-lab-1796224596", "a"))
	b := x.Resolve(pod("lab", "trace-lab-1796224597", "b"))
	if a.Name == b.Name || a.Kind != KindPod || b.Kind != KindPod {
		t.Fatalf("standalone pods merged: %+v %+v", a, b)
	}
	deployment := x.Resolve(pod("lab", "trace-lab-5b7bdb96df-c74j4", "c", controllerRef("ReplicaSet", "trace-lab-5b7bdb96df", "rs-1")))
	expectIdentity(t, deployment, "Deployment", "trace-lab", Controlled)
	if a.Kind == deployment.Kind {
		t.Fatalf("standalone pod attributed to the Deployment sharing its prefix: %+v", a)
	}
}

func TestResolveDeploymentAcrossRollout(t *testing.T) {
	x := labIndex()
	old := x.Resolve(pod("lab", "trace-lab-5b7bdb96df-c74j4", "p1", controllerRef("ReplicaSet", "trace-lab-5b7bdb96df", "rs-1")))
	next := x.Resolve(pod("lab", "trace-lab-747697fdf7-wt929", "p2", controllerRef("ReplicaSet", "trace-lab-747697fdf7", "rs-2")))
	expectIdentity(t, old, "Deployment", "trace-lab", Controlled)
	expectIdentity(t, next, "Deployment", "trace-lab", Controlled)
	if old.UID != "deploy-1" || next.UID != old.UID {
		t.Fatalf("rollout changed the Deployment identity: %+v %+v", old, next)
	}
}

func TestResolveDirectAndChainedControllers(t *testing.T) {
	x := labIndex()
	for _, tc := range []struct {
		name       string
		pod        *corev1.Pod
		kind, want string
		execution  string
	}{
		{"standalone ReplicaSet", pod("lab", "bare-rs-x2k4q", "p", controllerRef("ReplicaSet", "bare-rs", "rs-bare")), "ReplicaSet", "bare-rs", ""},
		{"StatefulSet keeps its controller", pod("lab", "db-0", "p", controllerRef("StatefulSet", "db", "sts")), "StatefulSet", "db", ""},
		{"DaemonSet", pod("lab", "agent-8j6s5", "p", controllerRef("DaemonSet", "agent", "ds")), "DaemonSet", "agent", ""},
		{"standalone Job", pod("lab", "migrate-abcde", "p", controllerRef("Job", "migrate", "job-2")), "Job", "migrate", ""},
		{"CronJob through Job", pod("lab", "backup-29123456-xk2p9", "p", controllerRef("Job", "backup-29123456", "job-1")), "CronJob", "backup", "backup-29123456"},
		{"custom controller through ReplicaSet", pod("lab", "rollout-6d8f7c9b5-zz9x8", "p", controllerRef("ReplicaSet", "rollout-6d8f7c9b5", "rs-rollout")), "Rollout", "rollout", ""},
		{"custom controller directly", pod("lab", "worker-abcde", "p", controllerRef("Workflow", "nightly", "wf")), "Workflow", "nightly", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := x.Resolve(tc.pod)
			expectIdentity(t, got, tc.kind, tc.want, Controlled)
			if got.Execution != tc.execution {
				t.Fatalf("execution = %q, want %q", got.Execution, tc.execution)
			}
		})
	}
}

func TestResolveIncompleteEvidenceRetainsStrongestVerifiedController(t *testing.T) {
	x := labIndex()
	ref := controllerRef("ReplicaSet", "trace-lab-5b7bdb96df", "rs-1")
	for _, tc := range []struct {
		name    string
		parents Parents
		ref     metav1.OwnerReference
		gap     Gap
	}{
		{"ReplicaSet evidence unavailable", nil, ref, GapParentUnavailable},
		{"ReplicaSet kind not acquired", NewIndex(nil, nil), ref, GapParentUnavailable},
		{"ReplicaSet deleted", NewIndex([]*appsv1.ReplicaSet{}, nil), ref, GapParentUnobserved},
		{"same name, different UID", x, controllerRef("ReplicaSet", "trace-lab-5b7bdb96df", "rs-old"), GapParentReplaced},
		{"Job deleted", x, controllerRef("Job", "backup-28000000", "job-gone"), GapParentUnobserved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(pod("lab", "p-1", "p", tc.ref), tc.parents)
			expectIdentity(t, got, tc.ref.Kind, tc.ref.Name, Partial)
			if got.Gap != tc.gap || got.Kind == "Deployment" || got.Kind == "CronJob" {
				t.Fatalf("gap = %q, want %q (identity %+v)", got.Gap, tc.gap, got)
			}
		})
	}
}

func TestResolveParentWithConflictingControllersIsPartial(t *testing.T) {
	x := NewIndex([]*appsv1.ReplicaSet{replicaSet("lab", "rs", "rs-1",
		controllerRef("Deployment", "a", "d1"), controllerRef("Deployment", "b", "d2"))}, nil)
	got := x.Resolve(pod("lab", "rs-abcde", "p", controllerRef("ReplicaSet", "rs", "rs-1")))
	expectIdentity(t, got, "ReplicaSet", "rs", Partial)
	if got.Gap != GapConflictingControllers {
		t.Fatalf("gap = %q", got.Gap)
	}
}

func TestResolveUntrustworthyPodReferences(t *testing.T) {
	x := labIndex()
	nonController := metav1.OwnerReference{Kind: "Deployment", Name: "trace-lab", UID: "deploy-1"}
	for _, tc := range []struct {
		name     string
		pod      *corev1.Pod
		evidence Evidence
		gap      Gap
	}{
		{"conflicting controllers", pod("lab", "p-1", "p", controllerRef("StatefulSet", "a", "1"), controllerRef("DaemonSet", "b", "2")), Unknown, GapConflictingControllers},
		{"controller without UID", pod("lab", "p-1", "p", controllerRef("StatefulSet", "a", "")), Unknown, GapMalformedReference},
		{"controller without kind", pod("lab", "p-1", "p", controllerRef("", "a", "1")), Unknown, GapMalformedReference},
		{"non-controller reference only", pod("lab", "p-1", "p", nonController), Standalone, GapNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := x.Resolve(tc.pod)
			expectIdentity(t, got, KindPod, "p-1", tc.evidence)
			if got.Gap != tc.gap {
				t.Fatalf("gap = %q, want %q", got.Gap, tc.gap)
			}
		})
	}
	if got := x.Resolve(nil); got.Evidence != Unknown || got.Gap != GapPodUnobserved || got.Verified() {
		t.Fatalf("nil pod = %+v", got)
	}
}

// Only the Pod's own references decide Pod scope, so a resolver with no
// parent evidence (opscart-scan) agrees with one that has it (dashboard).
func TestPodScopedDependsOnlyOnThePodsReferences(t *testing.T) {
	x := labIndex()
	for _, tc := range []struct {
		name string
		pod  *corev1.Pod
		want bool
	}{
		{"standalone", pod("lab", "trace-lab-1796224596", "p"), true},
		{"conflicting controllers", pod("lab", "p", "p", controllerRef("StatefulSet", "a", "1"), controllerRef("DaemonSet", "b", "2")), true},
		{"malformed controller", pod("lab", "p", "p", controllerRef("ReplicaSet", "api-7d8f9c6b5", "")), true},
		{"verified Deployment chain", pod("lab", "p", "p", controllerRef("ReplicaSet", "trace-lab-5b7bdb96df", "rs-1")), false},
		{"partial chain", pod("lab", "p", "p", controllerRef("ReplicaSet", "api-7d8f9c6b5", "rs-missing")), false},
		{"direct controller", pod("lab", "p", "p", controllerRef("DaemonSet", "agent", "ds")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withEvidence, without := x.Resolve(tc.pod).PodScoped(), Resolve(tc.pod, nil).PodScoped()
			if withEvidence != tc.want || without != tc.want {
				t.Fatalf("PodScoped = %v with parent evidence, %v without; want %v", withEvidence, without, tc.want)
			}
		})
	}
	if Resolve(nil, x).PodScoped() {
		t.Fatal("an unobserved pod is not known to be Pod-scoped")
	}
}

func TestResolveIsolatesNamespaces(t *testing.T) {
	x := NewIndex([]*appsv1.ReplicaSet{
		replicaSet("blue", "api-7d8f9c6b5", "rs-blue", controllerRef("Deployment", "api-blue", "d-blue")),
		replicaSet("green", "api-7d8f9c6b5", "rs-green", controllerRef("Deployment", "api-green", "d-green")),
	}, nil)
	blue := x.Resolve(pod("blue", "api-7d8f9c6b5-x", "p1", controllerRef("ReplicaSet", "api-7d8f9c6b5", "rs-blue")))
	green := x.Resolve(pod("green", "api-7d8f9c6b5-x", "p2", controllerRef("ReplicaSet", "api-7d8f9c6b5", "rs-green")))
	expectIdentity(t, blue, "Deployment", "api-blue", Controlled)
	expectIdentity(t, green, "Deployment", "api-green", Controlled)
	if blue.Namespace != "blue" || green.Namespace != "green" {
		t.Fatalf("namespace lost: %+v %+v", blue, green)
	}
	// A reference whose UID belongs to the other namespace's object is not
	// resolved through it.
	cross := x.Resolve(pod("blue", "api-7d8f9c6b5-y", "p3", controllerRef("ReplicaSet", "api-7d8f9c6b5", "rs-green")))
	if cross.Evidence != Partial || cross.Gap != GapParentReplaced {
		t.Fatalf("cross-namespace UID resolved: %+v", cross)
	}
}

func TestResolvePodRecreatedWithSameNameIsANewIncarnation(t *testing.T) {
	first := Resolve(pod("lab", "trace-lab-1796224596", "uid-1"), nil)
	second := Resolve(pod("lab", "trace-lab-1796224596", "uid-2"), nil)
	if first.Kind != second.Kind || first.Name != second.Name {
		t.Fatalf("recreated pod changed workload identity: %+v %+v", first, second)
	}
	if first.UID == second.UID {
		t.Fatal("pod incarnations are indistinguishable")
	}
}

func TestResolvePodsKeysByNamespaceAndName(t *testing.T) {
	x := labIndex()
	got := x.ResolvePods([]*corev1.Pod{pod("lab", "a", "1"), nil, pod("other", "a", "2", controllerRef("DaemonSet", "agent", "ds"))})
	if len(got) != 2 || got[PodKey("lab", "a")].Kind != KindPod || got[PodKey("other", "a")].Kind != "DaemonSet" {
		t.Fatalf("ResolvePods = %+v", got)
	}
	var nilIndex *Index
	if id := nilIndex.Resolve(pod("lab", "a", "1", controllerRef("ReplicaSet", "rs", "r"))); id.Evidence != Partial || id.Gap != GapParentUnavailable {
		t.Fatalf("nil index = %+v", id)
	}
}
