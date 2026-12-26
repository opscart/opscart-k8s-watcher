package main

import (
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Synthetic Kubernetes evidence shaped like the seven acceptance workloads.
// Names are fixture data only; production code matches none of them.
var kubeNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func ago(d time.Duration) metav1.Time { return metav1.NewTime(kubeNow.Add(-d)) }

// kubeScenario is one workload's evidence and what its diagnosis must and
// must not contain.
type kubeScenario struct {
	name      string
	subject   investigation.Target
	ev        kubernetesEvidence
	family    investigation.Family
	findings  []investigation.FindingCode
	forbidden []investigation.ActionCode
	noText    []string
}

func fixturePod(ns, name, uid string, init []corev1.Container, containers ...corev1.Container) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid)},
		Spec: corev1.PodSpec{RestartPolicy: corev1.RestartPolicyAlways, NodeName: "minikube",
			InitContainers: init, Containers: containers}}
}

func httpProbe(path string, port intstr.IntOrString, threshold int32) *corev1.Probe {
	return &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: path, Port: port}},
		PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: threshold}
}

func waitingStatus(name, reason string, restarts int32, last *corev1.ContainerStateTerminated) corev1.ContainerStatus {
	s := corev1.ContainerStatus{Name: name, RestartCount: restarts,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason}}}
	if last != nil {
		s.LastTerminationState.Terminated = last
	}
	return s
}

func endedRun(reason string, exit int32, started, finished time.Duration, id string) *corev1.ContainerStateTerminated {
	return &corev1.ContainerStateTerminated{Reason: reason, ExitCode: exit, StartedAt: ago(started),
		FinishedAt: ago(finished), ContainerID: "containerd://" + id}
}

func kubeRunningStatus(name string, ready bool, started time.Duration, restarts int32) corev1.ContainerStatus {
	return corev1.ContainerStatus{Name: name, Ready: ready, RestartCount: restarts, ContainerID: "containerd://" + name + "-now",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: ago(started)}}}
}

func podEventFor(pod *corev1.Pod, uid, typ, reason, component, fieldPath, message string, count int32, last time.Duration) corev1.Event {
	return corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: pod.Namespace, UID: types.UID(uid)},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID, FieldPath: fieldPath},
		Type:           typ, Reason: reason, Message: message, Count: count, Source: corev1.EventSource{Component: component},
		FirstTimestamp: ago(last + time.Hour), LastTimestamp: ago(last)}
}

func standalone(cluster string, pod *corev1.Pod) investigation.Target {
	return investigation.Target{Cluster: cluster, Namespace: pod.Namespace, WorkloadKind: "Pod",
		WorkloadName: pod.Name, WorkloadUID: string(pod.UID)}
}

func deployment(cluster, ns, name string) investigation.Target {
	return investigation.Target{Cluster: cluster, Namespace: ns, WorkloadKind: "Deployment", WorkloadName: name,
		WorkloadUID: "uid-deploy-" + name}
}

func evidence(pod *corev1.Pod, events ...corev1.Event) kubernetesEvidence {
	return kubernetesEvidence{pod: pod, events: events, collectedAt: kubeNow}
}

func kubeScenarios() []kubeScenario {
	var out []kubeScenario

	// 1: a standalone Python pod repeatedly exits with code 1; no probes,
	// resources or configuration references.
	trace := fixturePod("opscart-ai-lab", "trace-lab-1796224596", "uid-trace", nil,
		corev1.Container{Name: "trace", Image: "python:3.12-slim"})
	trace.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("trace", "CrashLoopBackOff", 4712,
		endedRun("Error", 1, 2*time.Minute, 110*time.Second, "trace-4711"))}
	out = append(out, kubeScenario{name: "trace-lab-1796224596", subject: standalone("opscart", trace),
		ev: evidence(trace, podEventFor(trace, "ev-backoff", "Warning", "BackOff", "kubelet",
			"spec.containers{trace}", "Back-off restarting failed container trace", 22000, time.Minute)),
		family:   investigation.FamilyTermination,
		findings: []investigation.FindingCode{investigation.FindingExitNonZero, investigation.FindingRestartBackoff},
		forbidden: []investigation.ActionCode{investigation.ActionVerifyProbeEndpoint, investigation.ActionReviewMemoryUsage,
			investigation.ActionVerifyConfigReference, investigation.ActionCheckProbeHealth},
		noText: []string{"probe", "memory", "Secret", "ConfigMap", "OOM", "deterministic"}})

	// 2: NGINX completes with exit 0 while its liveness probe requests a
	// path that returns 404 at a failure threshold of 1; the last probe event
	// predates the latest run and no Killing event is retained.
	checkout := fixturePod("payments", "checkout-api-6d8f9c7b5-x2x9q", "uid-checkout", nil,
		corev1.Container{Name: "nginx", Image: "nginx:1.27",
			LivenessProbe: httpProbe("/this-path-does-not-exist", intstr.FromString("http"), 1)})
	checkout.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("nginx", "CrashLoopBackOff", 9,
		endedRun("Completed", 0, 90*time.Second, 60*time.Second, "nginx-8"))}
	out = append(out, kubeScenario{name: "checkout-api", subject: deployment("minikube", "payments", "checkout-api"),
		ev: evidence(checkout, podEventFor(checkout, "ev-live", "Warning", "Unhealthy", "kubelet", "spec.containers{nginx}",
			"Liveness probe failed: HTTP probe failed with statuscode: 404", 27, 5*time.Minute)),
		family: investigation.FamilyProbe,
		findings: []investigation.FindingCode{investigation.FindingProbeRestart, investigation.FindingExitsSuccessfully,
			investigation.FindingRestartBackoff},
		forbidden: []investigation.ActionCode{investigation.ActionCompareDeployedRoute, investigation.ActionInspectRunLogs},
		noText:    []string{"/health", "/ready", "dependency route", "outbound"}})

	// 3, 4: Java services running but unready with readiness HTTP 503.
	for _, name := range []string{"java-identity", "java-downstream-404"} {
		pod := fixturePod("opscart-ai-lab", name+"-7c9d8-abcde", "uid-"+name, nil,
			corev1.Container{Name: "app", Image: "eclipse-temurin:21-jre",
				ReadinessProbe: httpProbe("/actuator/health/readiness", intstr.FromInt32(8080), 3)})
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", false, 20*time.Minute, 0)}
		out = append(out, kubeScenario{name: name, subject: deployment("opscart", "opscart-ai-lab", name),
			ev: evidence(pod, podEventFor(pod, "ev-ready-"+name, "Warning", "Unhealthy", "kubelet", "spec.containers{app}",
				"Readiness probe failed: HTTP probe failed with statuscode: 503", 120, 10*time.Second)),
			family:    investigation.FamilyProbe,
			findings:  []investigation.FindingCode{investigation.FindingReadinessFailing},
			forbidden: []investigation.ActionCode{investigation.ActionConfirmCredentialExpiry, investigation.ActionCompareDeployedRoute},
			noText:    []string{"credential", "token", "expired", "restarted", "outbound", "HTTP 404"}})
	}

	// 5: standalone pods whose init container fails; the app waits.
	for _, tc := range []struct{ pod, init string }{{"init-identity-401-lab", "fetch-token"}, {"init-identity-lab", "acquire-token"}} {
		pod := fixturePod("opscart-ai-lab", tc.pod, "uid-"+tc.pod,
			[]corev1.Container{{Name: tc.init, Image: "curlimages/curl:8.10.1"}},
			corev1.Container{Name: "app", Image: "nginx:1.27"})
		pod.Status.InitContainerStatuses = []corev1.ContainerStatus{waitingStatus(tc.init, "CrashLoopBackOff", 31,
			endedRun("Error", 1, 40*time.Second, 38*time.Second, tc.init+"-30"))}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "PodInitializing", 0, nil)}
		out = append(out, kubeScenario{name: tc.pod, subject: standalone("opscart", pod), ev: evidence(pod),
			family: investigation.FamilyTermination,
			findings: []investigation.FindingCode{investigation.FindingExitNonZero, investigation.FindingWaitingOnInit,
				investigation.FindingRestartBackoff},
			forbidden: []investigation.ActionCode{investigation.ActionVerifyProbeEndpoint, investigation.ActionReviewMemoryUsage},
			noText:    []string{"-c app", "memory"}})
	}

	// 6: a standalone pod referencing a claim that the lookup did not find.
	pvc := fixturePod("opscart-ai-lab", "missing-pvc-lab", "uid-pvc", nil, corev1.Container{Name: "app", Image: "busybox:1.36",
		Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}}})
	pvc.Spec.NodeName = ""
	pvc.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "lab-data"}}}}
	pvc.Status.Phase = corev1.PodPending
	pvc.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable"}}
	ev := evidence(pvc, podEventFor(pvc, "ev-sched", "Warning", "FailedScheduling", "default-scheduler", "",
		`0/1 nodes are available: persistentvolumeclaim "lab-data" not found. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.`,
		14, 30*time.Second))
	ev.claims = []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceObservation, Summary: "Referenced persistent volume claim",
		Details: "pod=missing-pvc-lab; claim=lab-data; source_unavailable=not_found"}}
	out = append(out, kubeScenario{name: "missing-pvc-lab", subject: standalone("opscart", pvc), ev: ev,
		family:    investigation.FamilyScheduling,
		findings:  []investigation.FindingCode{investigation.FindingClaimNotFound},
		forbidden: []investigation.ActionCode{investigation.ActionInspectRunLogs, investigation.ActionConfirmStableRun},
		noText:    []string{"kubectl logs", "restart the", "Recreate"}})
	return out
}
