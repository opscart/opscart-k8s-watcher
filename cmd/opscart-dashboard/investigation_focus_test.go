package main

import (
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// Synthetic mesh pods: a service-mesh proxy and application containers,
// in any specification and status order.

func meshContainer(name string) corev1.Container {
	return corev1.Container{Name: name, Image: "registry.example/" + name + ":1"}
}

func meshPod(containers []corev1.Container, statuses ...corev1.ContainerStatus) *corev1.Pod {
	pod := fixturePod("orders", "order-engine-v2-59df9bdc78-abcde", "uid-order-engine", nil, containers...)
	pod.Status.Phase = corev1.PodRunning
	pod.Status.ContainerStatuses = statuses
	return pod
}

// recovered is a container running again after an earlier run ended with
// reason and exit.
func recovered(name string, restarts int32, reason string, exit int32) corev1.ContainerStatus {
	s := kubeRunningStatus(name, true, 2*time.Minute, restarts)
	s.LastTerminationState.Terminated = endedRun(reason, exit, 30*time.Minute, 3*time.Minute, name+"-prev")
	return s
}

func healthy(name string) corev1.ContainerStatus { return kubeRunningStatus(name, true, time.Hour, 0) }

func TestSelectInvestigationFocus(t *testing.T) {
	proxy, app, worker := meshContainer("istio-proxy"), meshContainer("order-engine-v2"), meshContainer("ledger-worker")
	annotated := func(pod *corev1.Pod, name string) *corev1.Pod {
		pod.Annotations = map[string]string{defaultContainerAnnotation: name}
		return pod
	}
	probeEvent := func(pod *corev1.Pod, container string) []corev1.Event {
		return []corev1.Event{podEventFor(pod, "ev-"+container, "Warning", "Unhealthy", "kubelet", "spec.containers{"+container+"}",
			"Readiness probe failed: HTTP probe failed with statuscode: 503", 40, time.Minute)}
	}
	istioProbed := meshPod([]corev1.Container{proxy, {Name: "order-engine-v2",
		ReadinessProbe: httpProbe("/app-health/order-engine-v2/readyz", intstr.FromInt32(15020), 3)}},
		healthy("istio-proxy"), kubeRunningStatus("order-engine-v2", false, time.Hour, 0))
	unready := meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), kubeRunningStatus("order-engine-v2", false, time.Hour, 0))
	bothUnready := meshPod([]corev1.Container{proxy, app}, kubeRunningStatus("istio-proxy", false, time.Hour, 0),
		kubeRunningStatus("order-engine-v2", false, time.Hour, 0))
	init := fixturePod("orders", "init-lab", "uid-init", []corev1.Container{meshContainer("migrate")}, proxy, app)
	init.Status.InitContainerStatuses = []corev1.ContainerStatus{waitingStatus("migrate", "CrashLoopBackOff", 4,
		endedRun("Error", 1, 2*time.Minute, time.Minute, "migrate-3"))}
	init.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("istio-proxy", "PodInitializing", 0, nil),
		waitingStatus("order-engine-v2", "PodInitializing", 0, nil)}
	always := corev1.ContainerRestartPolicyAlways
	native := fixturePod("orders", "native-lab", "uid-native", []corev1.Container{{Name: "istio-proxy", RestartPolicy: &always}}, app)
	started := true
	native.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "istio-proxy", Ready: true, Started: &started,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	native.Status.ContainerStatuses = []corev1.ContainerStatus{recovered("order-engine-v2", 3, "OOMKilled", 137)}
	pvc := fixturePod("orders", "missing-pvc", "uid-pvc", nil, proxy, app)
	pvc.Status.Phase = corev1.PodPending

	tests := []struct {
		name, issue, named string
		pod                *corev1.Pod
		events             func(*corev1.Pod) []corev1.Event
		want               string
		basis              focusBasis
		also               []string
	}{
		// 1-3: the production shape in every order.
		{name: "proxy first, application recovered from OOMKilled", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137)),
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "reversed specification order", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{app, proxy}, recovered("order-engine-v2", 3, "OOMKilled", 137), healthy("istio-proxy")),
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "status order differs from specification order", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{proxy, app}, recovered("order-engine-v2", 3, "OOMKilled", 137), healthy("istio-proxy")),
			want: "order-engine-v2", basis: focusByEvidence},
		// 4: the proxy is the failing container.
		{name: "proxy recovered from OOMKilled, application healthy", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{proxy, app}, recovered("istio-proxy", 1, "OOMKilled", 137), healthy("order-engine-v2")),
			want: "istio-proxy", basis: focusByEvidence},
		// 5: restarts never outrank the issue's own evidence.
		{name: "sidecar restarts more, only the application OOMKilled", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{proxy, app}, recovered("istio-proxy", 40, "Error", 1), recovered("order-engine-v2", 3, "OOMKilled", 137)),
			want: "order-engine-v2", basis: focusByEvidence},
		// 6: exit code 137 is not OOMKilled evidence.
		{name: "exit 137 without OOMKilled establishes nothing", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), recovered("order-engine-v2", 3, "Error", 137)),
			want: "istio-proxy", basis: focusByFallback},
		// 7-8: CrashLoopBackOff in either container.
		{name: "application in CrashLoopBackOff", issue: store.IssueCrashLoop,
			pod: meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"),
				waitingStatus("order-engine-v2", "CrashLoopBackOff", 9, endedRun("Error", 1, 2*time.Minute, time.Minute, "oe-8"))),
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "proxy in CrashLoopBackOff", issue: store.IssueCrashLoop,
			pod: meshPod([]corev1.Container{app, proxy}, healthy("order-engine-v2"),
				waitingStatus("istio-proxy", "CrashLoopBackOff", 5, endedRun("Error", 255, 2*time.Minute, time.Minute, "px-4"))),
			want: "istio-proxy", basis: focusByEvidence},
		// 9-10: probe failures.
		{name: "application unready, proxy ready", issue: store.IssueProbeFailure, pod: unready,
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "mesh-rewritten probe reported against the application", issue: store.IssueProbeFailure, pod: istioProbed,
			events: func(p *corev1.Pod) []corev1.Event { return probeEvent(p, "order-engine-v2") }, want: "order-engine-v2", basis: focusByEvidence},
		{name: "a probe event decides between several unready containers", issue: store.IssueProbeFailure, pod: bothUnready,
			events: func(p *corev1.Pod) []corev1.Event { return probeEvent(p, "order-engine-v2") }, want: "order-engine-v2", basis: focusByEvidence},
		{name: "several unready containers without an event stay unattributed", issue: store.IssueProbeFailure, pod: bothUnready,
			want: "istio-proxy", basis: focusByFallback},
		// 11 and 24: init containers.
		{name: "blocking init container", issue: store.IssueCrashLoop, pod: init, want: "migrate", basis: focusByEvidence},
		{name: "blocking init container for a startup-blocked pod", issue: store.IssuePodStartupBlocked, pod: init, want: "migrate", basis: focusByEvidence},
		{name: "a running native sidecar does not block; the OOMKilled application is the focus", issue: store.IssueOOMKilled,
			pod: native, want: "order-engine-v2", basis: focusByEvidence},
		// 12-13: several application containers.
		{name: "only one of several application containers matches", issue: store.IssueOOMKilled,
			pod: meshPod([]corev1.Container{proxy, worker, app}, healthy("istio-proxy"), recovered("ledger-worker", 2, "Error", 1),
				recovered("order-engine-v2", 3, "OOMKilled", 137)),
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "a current OOM kill outranks an earlier one", issue: store.IssueOOMKilled,
			pod: meshPod([]corev1.Container{proxy, worker, app}, healthy("istio-proxy"), recovered("ledger-worker", 1, "OOMKilled", 137),
				corev1.ContainerStatus{Name: "order-engine-v2", RestartCount: 3, State: corev1.ContainerState{
					Terminated: endedRun("OOMKilled", 137, 2*time.Minute, time.Second, "oe-3")}}),
			want: "order-engine-v2", basis: focusByEvidence},
		{name: "equal evidence: lowest name, the others kept", issue: store.IssueOOMKilled,
			pod: meshPod([]corev1.Container{app, worker, proxy}, recovered("order-engine-v2", 3, "OOMKilled", 137),
				recovered("ledger-worker", 1, "OOMKilled", 137), healthy("istio-proxy")),
			want: "ledger-worker", basis: focusByEvidence, also: []string{"order-engine-v2"}},
		// 14-16: the default-container annotation.
		{name: "valid annotation when nothing attributes the finding", issue: store.IssueOOMKilled,
			pod:  annotated(meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), healthy("order-engine-v2")), "order-engine-v2"),
			want: "order-engine-v2", basis: focusByAnnotation},
		{name: "annotation naming no container is ignored", issue: store.IssueOOMKilled,
			pod:  annotated(meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), healthy("order-engine-v2")), "ghost"),
			want: "istio-proxy", basis: focusByFallback},
		{name: "annotation never overrides incident evidence", issue: store.IssueOOMKilled,
			pod: annotated(meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137)),
				"istio-proxy"),
			want: "order-engine-v2", basis: focusByEvidence},
		// The finding's own container, and one the pod no longer has (18).
		{name: "the link's container is kept", issue: store.IssueOOMKilled, named: "istio-proxy",
			pod:  meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137)),
			want: "istio-proxy", basis: focusByName},
		{name: "a container the pod no longer has is not kept", issue: store.IssueOOMKilled, named: "order-engine-v1",
			pod:  meshPod([]corev1.Container{proxy, app}, healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137)),
			want: "order-engine-v2", basis: focusByEvidence},
		// 22: a pod that never started has no container evidence.
		{name: "never-started pod", issue: store.IssuePodStartupBlocked, pod: pvc, want: "istio-proxy", basis: focusByFallback},
		// 23: a single container.
		{name: "single container", issue: store.IssueOOMKilled,
			pod:  meshPod([]corev1.Container{app}, recovered("order-engine-v2", 1, "OOMKilled", 137)),
			want: "order-engine-v2", basis: focusByEvidence},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var events []corev1.Event
			if tc.events != nil {
				events = tc.events(tc.pod)
			}
			got := selectInvestigationFocus(tc.pod, tc.issue, tc.named, nil, events)
			if got.Container != tc.want || got.Basis != tc.basis || !slices.Equal(got.Also, tc.also) {
				t.Fatalf("focus %+v, want %s by %s also %v", got, tc.want, tc.basis, tc.also)
			}
		})
	}
}

// The scan's attribution decides before what the pod shows now, for the same
// pod instance and containers it still has.
func TestFocusFollowsTheScan(t *testing.T) {
	proxy, app, worker := meshContainer("istio-proxy"), meshContainer("order-engine-v2"), meshContainer("ledger-worker")
	between := meshPod([]corev1.Container{proxy, app, worker}, healthy("istio-proxy"), recovered("order-engine-v2", 5, "Error", 1), healthy("ledger-worker"))
	looping := meshPod([]corev1.Container{proxy, app, worker}, healthy("istio-proxy"), recovered("order-engine-v2", 5, "Error", 1),
		waitingStatus("ledger-worker", "CrashLoopBackOff", 9, endedRun("Error", 1, 2*time.Minute, time.Minute, "lw")))
	always := corev1.ContainerRestartPolicyAlways
	native := between.DeepCopy()
	native.Spec.InitContainers = []corev1.Container{{Name: "mesh-agent", RestartPolicy: &always}}
	started := true
	native.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "mesh-agent", Started: &started, RestartCount: 4,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}
	blocked := between.DeepCopy()
	blocked.Spec.InitContainers = []corev1.Container{{Name: "migrate"}}
	blocked.Status.InitContainerStatuses = []corev1.ContainerStatus{waitingStatus("migrate", "CrashLoopBackOff", 2, endedRun("Error", 1, 2*time.Minute, time.Minute, "m"))}
	for _, tc := range []struct {
		name  string
		pod   *corev1.Pod
		uid   string
		names []string
		named string
		want  string
		basis focusBasis
		also  []string
	}{
		{"running between two failures", between, "", []string{"order-engine-v2"}, "", "order-engine-v2", focusByScan, nil},
		{"another container fails by now", looping, "", []string{"order-engine-v2"}, "", "order-engine-v2", focusByScan, nil},
		{"several, one fails now", looping, "", []string{"ledger-worker", "order-engine-v2"}, "", "ledger-worker", focusByScan, []string{"order-engine-v2"}},
		{"several, none fails now", between, "", []string{"ledger-worker", "order-engine-v2"}, "", "ledger-worker", focusByScan, []string{"order-engine-v2"}},
		{"native sidecar", native, "", []string{"mesh-agent"}, "", "mesh-agent", focusByScan, nil},
		{"an init container blocks by now", blocked, "", []string{"order-engine-v2"}, "", "migrate", focusByBlockingInit, nil},
		{"the link names another", between, "", []string{"order-engine-v2"}, "istio-proxy", "istio-proxy", focusByName, nil},
		{"replaced pod", looping, "other", []string{"order-engine-v2"}, "", "ledger-worker", focusByEvidence, nil},
		{"container is gone", looping, "", []string{"order-engine-v1"}, "", "ledger-worker", focusByEvidence, nil},
		{"attributed to none", between, "", nil, "", "istio-proxy", focusByFallback, nil},
	} {
		scanned := &analyzer.ContainerAttribution{PodUID: tc.pod.UID, Containers: tc.names}
		if tc.uid != "" {
			scanned.PodUID = types.UID(tc.uid)
		}
		if got := selectInvestigationFocus(tc.pod, store.IssueCrashLoop, tc.named, scanned, nil); got.Container != tc.want || got.Basis != tc.basis || !slices.Equal(got.Also, tc.also) {
			t.Errorf("%s: %+v, want %s by %s also %v", tc.name, got, tc.want, tc.basis, tc.also)
		}
	}
}

// 13: the choice and the containers it names do not depend on
// specification or status order.
func TestInvestigationFocusOrderIndependent(t *testing.T) {
	containers := []corev1.Container{meshContainer("istio-proxy"), meshContainer("order-engine-v2"), meshContainer("ledger-worker"),
		meshContainer("audit-agent")}
	statuses := []corev1.ContainerStatus{healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137),
		recovered("ledger-worker", 9, "OOMKilled", 137), recovered("audit-agent", 50, "Error", 137)}
	rng := rand.New(rand.NewSource(11))
	var want pageFocus
	for n := range 40 {
		c, s := slices.Clone(containers), slices.Clone(statuses)
		rng.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
		rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		got := selectInvestigationFocus(meshPod(c, s...), store.IssueOOMKilled, "", nil, nil)
		if n == 0 {
			want = got
		} else if !reflect.DeepEqual(got, want) {
			t.Fatalf("order %d: %+v, want %+v", n, got, want)
		}
	}
	if want.Container != "ledger-worker" || !slices.Equal(want.Also, []string{"order-engine-v2"}) {
		t.Fatalf("focus %+v", want)
	}
	if note := focusNote(meshPod(containers, statuses...), want); note !=
		"Kubernetes reports the same evidence for container order-engine-v2. This page shows ledger-worker; select another container in Container logs to inspect it." {
		t.Errorf("note %q", note)
	}
}

// The page says when nothing attributes the finding to one container of a
// multi-container pod, and says nothing when the evidence decides.
func TestFocusNote(t *testing.T) {
	two := meshPod([]corev1.Container{meshContainer("istio-proxy"), meshContainer("order-engine-v2")})
	for _, tc := range []struct {
		pod  *corev1.Pod
		f    pageFocus
		want string
	}{
		{two, pageFocus{Container: "order-engine-v2", Basis: focusByEvidence}, ""},
		{two, pageFocus{Container: "istio-proxy", Basis: focusByFallback},
			"No container status or event attributes this finding to one container. This page shows istio-proxy, the first container in the pod specification."},
		{two, pageFocus{Container: "order-engine-v2", Basis: focusByAnnotation},
			"No container status or event attributes this finding to one container. This page shows order-engine-v2, the pod's default container."},
		{meshPod([]corev1.Container{meshContainer("app")}), pageFocus{Container: "app", Basis: focusByFallback}, ""},
	} {
		if got := focusNote(tc.pod, tc.f); got != tc.want {
			t.Errorf("note %q, want %q", got, tc.want)
		}
	}
}

// 25-26: AI evidence names the same incident container as the page, and an
// analysis captured for one container cannot match evidence for another.
func TestAIEvidenceTargetsIncidentContainer(t *testing.T) {
	issue := warRoomIssue{Type: store.IssueOOMKilled, Namespace: "orders", Resource: "order-engine-v2-59df9bdc78-abcde"}
	appOOM := meshPod([]corev1.Container{meshContainer("istio-proxy"), meshContainer("order-engine-v2")},
		healthy("istio-proxy"), recovered("order-engine-v2", 3, "OOMKilled", 137))
	proxyOOM := meshPod([]corev1.Container{meshContainer("istio-proxy"), meshContainer("order-engine-v2")},
		recovered("istio-proxy", 1, "OOMKilled", 137), healthy("order-engine-v2"))

	target, known, _ := warRoomAITargetContainer(string(appOOM.UID), buildWarRoomAIContainerEvidence(appOOM), issue)
	if !known || target.name != "order-engine-v2" || target.name != selectInvestigationFocus(appOOM, issue.Type, "", nil, nil).Container {
		t.Fatalf("AI target %q known=%v", target.name, known)
	}
	if c, _ := investigationTarget(appOOM, issue); c == nil || c.Name != "order-engine-v2" {
		t.Fatalf("live AI log target %+v", c)
	}
	// The proxy's logs stay outside AI log evidence by policy; the target
	// is never replaced by the healthy application.
	if c, _ := investigationTarget(proxyOOM, issue); c != nil {
		t.Fatalf("live AI log target %q for an OOMKilled proxy", c.Name)
	}

	stable := func(pod *corev1.Pod) []aianalysis.EvidenceItem {
		index := buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, time.Now())
		var set warRoomAIEvidenceSet
		appendWarRoomAIPodEvidence(&set, index, issue)
		return set.stableItems
	}
	a, p := stable(appOOM), stable(proxyOOM)
	if reflect.DeepEqual(a, p) {
		t.Fatal("evidence for two different incident containers is identical, so a cached analysis could be reused")
	}
	if !strings.Contains(a[0].Details, "target_container=order-engine-v2") || !strings.Contains(p[0].Details, "target_container=istio-proxy") {
		t.Fatalf("pod observation %q / %q", a[0].Details, p[0].Details)
	}
}
