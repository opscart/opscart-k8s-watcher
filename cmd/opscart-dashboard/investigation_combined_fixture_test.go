package main

import (
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Synthetic evidence shaped like the seven acceptance workloads, Kubernetes
// state and application log together. Names are fixture data only;
// production code matches none of them.

type combinedScenario struct {
	name    string
	subject investigation.Target
	pod     *corev1.Pod
	events  []corev1.Event
	read    *localLogRead // the run an operator would select; nil when none can be read

	primary   investigation.FindingCode   // of the Kubernetes-only diagnosis
	analyzed  investigation.FindingCode   // primary once logs are analyzed; "" when it stays primary
	findings  []investigation.FindingCode // also present once logs are analyzed
	relation  investigation.Relationship  // of the application finding to the Kubernetes-only primary; "" for none
	next      []investigation.ActionCode  // present once logs are analyzed
	forbidden []investigation.ActionCode
	limits    []investigation.GapCode
	noText    []string // in no summary
}

const (
	routeRejected = "ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"
)

var (
	pythonTrace = []string{"Traceback (most recent call last):", `  File "/app/main.py", line 12, in <module>`,
		"    total = compute(None)", `  File "/app/main.py", line 8, in compute`, "    return value + 1",
		"TypeError: unsupported operand type(s) for +: 'NoneType' and 'int'"}
	nginxStartup = []string{"/docker-entrypoint.sh: Configuration complete; ready for start up",
		"2026/12/20 11:58:30 [notice] 1#1: using the \"epoll\" event method",
		"2026/12/20 11:58:30 [notice] 1#1: start worker processes",
		`10.244.0.1 - - [20/Dec/2026:11:58:40 +0000] "GET /this-path-does-not-exist HTTP/1.1" 404 153 "-" "kube-probe/1.31"`}
)

// fixtureRead is a bounded read of one run, collected at kubeNow.
func fixtureRead(container, containerID string, recency investigation.Recency, records ...string) *localLogRead {
	return &localLogRead{container: container, containerID: "containerd://" + containerID, recency: recency,
		data: localLog(records...), collectedAt: kubeNow, outcome: investigation.ReadLines}
}

func (s combinedScenario) evidence() kubernetesEvidence {
	return kubernetesEvidence{pod: s.pod, events: s.events, collectedAt: kubeNow}
}

func combinedScenarios() []combinedScenario {
	var out []combinedScenario

	// 1, 2: Java services running but unready, readiness HTTP 503, with an
	// application failure in the same run.
	for _, tc := range []struct {
		name, record string
		port         int32
		found        investigation.FindingCode
		next         investigation.ActionCode
		forbidden    []investigation.ActionCode
		noText       []string
	}{
		{"java-identity", tokenSimulated, 8080, investigation.FindingTokenRejected, investigation.ActionCode(investigation.CheckIdentityProvider),
			[]investigation.ActionCode{investigation.ActionConfirmCredentialExpiry, investigation.ActionCompareDeployedRoute},
			[]string{"rotate it only", "reported that the client secret expired"}},
		{"java-downstream-404", routeRejected, 18080, investigation.FindingRouteRejected, investigation.ActionCompareDeployedRoute,
			[]investigation.ActionCode{investigation.ActionChangeDependencyRoute, investigation.ActionCode(investigation.CheckIdentityProvider)},
			[]string{"change the", "/v2", "token"}},
	} {
		pod := fixturePod("opscart-ai-lab", tc.name+"-7c9d8-abcde", "uid-"+tc.name, nil,
			corev1.Container{Name: "app", Image: "eclipse-temurin:21-jre", ReadinessProbe: httpProbe("/ready", intstr.FromInt32(tc.port), 3)})
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", false, 20*time.Minute, 0)}
		out = append(out, combinedScenario{name: tc.name, subject: deployment("opscart", "opscart-ai-lab", tc.name), pod: pod,
			events: []corev1.Event{podEventFor(pod, "ev-ready-"+tc.name, "Warning", "Unhealthy", "kubelet", "spec.containers{app}",
				"Readiness probe failed: HTTP probe failed with statuscode: 503", 120, 10*time.Second)},
			read:    fixtureRead("app", "app-now", investigation.RecencyCurrent, "INFO starting service", tc.record),
			primary: investigation.FindingReadinessFailing, analyzed: tc.found, relation: investigation.RelationPossible,
			findings:  []investigation.FindingCode{tc.found, investigation.FindingSameRun},
			next:      []investigation.ActionCode{tc.next, investigation.ActionCode(investigation.CheckReadinessDep)},
			forbidden: append(tc.forbidden, investigation.ActionCheckProbeHealth, investigation.ActionInspectRunLogs),
			limits:    []investigation.GapCode{investigation.GapCauseUnverified}, noText: tc.noText})
	}

	// 3: a standalone pod whose init container keeps failing after a token
	// rejection; the app has never started.
	initPod := fixturePod("opscart-ai-lab", "init-identity-401-lab", "uid-init-401",
		[]corev1.Container{{Name: "setup", Image: "curlimages/curl:8.10.1"}}, corev1.Container{Name: "app", Image: "nginx:1.27"})
	initPod.Status.InitContainerStatuses = []corev1.ContainerStatus{waitingStatus("setup", "CrashLoopBackOff", 31,
		endedRun("Error", 1, 40*time.Second, 38*time.Second, "setup-30"))}
	initPod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "PodInitializing", 0, nil)}
	out = append(out, combinedScenario{name: "init-identity-401-lab", subject: standalone("opscart", initPod), pod: initPod,
		read:    fixtureRead("setup", "setup-30", investigation.RecencyPrevious, "fetching token", tokenUnexplained),
		primary: investigation.FindingExitNonZero, analyzed: investigation.FindingTokenRejected, relation: investigation.RelationPossible,
		findings: []investigation.FindingCode{investigation.FindingTokenRejected, investigation.FindingWaitingOnInit,
			investigation.FindingSameRun},
		next:      []investigation.ActionCode{investigation.ActionCode(investigation.CheckIdentityProvider), investigation.ActionCheckExitRelation},
		forbidden: []investigation.ActionCode{investigation.ActionInspectRunLogs, investigation.ActionConfirmCredentialExpiry},
		limits:    []investigation.GapCode{investigation.GapCauseUnverified},
		noText:    []string{"Container app (", "container app failed", "rejection caused"}})

	// 4: the same shape with restartPolicy Never: the init container's only
	// run is its current, terminated one, and the expiry is a drill.
	drill := fixturePod("opscart-ai-lab", "init-identity-lab", "uid-init-lab",
		[]corev1.Container{{Name: "setup", Image: "curlimages/curl:8.10.1"}}, corev1.Container{Name: "app", Image: "nginx:1.27"})
	drill.Spec.RestartPolicy = corev1.RestartPolicyNever
	drill.Status.Phase = corev1.PodFailed
	drill.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "setup", ContainerID: "containerd://setup-0",
		State: corev1.ContainerState{Terminated: endedRun("Error", 1, 5*time.Minute, 4*time.Minute, "setup-0")}}}
	drill.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "PodInitializing", 0, nil)}
	out = append(out, combinedScenario{name: "init-identity-lab", subject: standalone("opscart", drill), pod: drill,
		read:    fixtureRead("setup", "setup-0", investigation.RecencyCurrent, tokenSimulated),
		primary: investigation.FindingExitNonZero, analyzed: investigation.FindingTokenRejected, relation: investigation.RelationPossible,
		findings: []investigation.FindingCode{investigation.FindingTokenRejected, investigation.FindingWaitingOnInit,
			investigation.FindingSameRun},
		next:      []investigation.ActionCode{investigation.ActionCode(investigation.CheckIdentityProvider), investigation.ActionCheckExitRelation},
		forbidden: []investigation.ActionCode{investigation.ActionConfirmCredentialExpiry, investigation.ActionInspectRunLogs},
		limits:    []investigation.GapCode{investigation.GapCauseUnverified},
		noText:    []string{"rotate it only", "Container app ("}})

	// 5: a Python process exits 1 thousands of times; its traceback is read
	// by structure and related to the exit as possible, never as its cause.
	trace := fixturePod("opscart-ai-lab", "trace-lab-1796224596", "uid-trace", nil,
		corev1.Container{Name: "trace", Image: "python:3.12-slim"})
	trace.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("trace", "CrashLoopBackOff", 4712,
		endedRun("Error", 1, 2*time.Minute, 110*time.Second, "trace-4711"))}
	out = append(out, combinedScenario{name: "trace-lab-1796224596", subject: standalone("opscart", trace), pod: trace,
		events: []corev1.Event{podEventFor(trace, "ev-backoff", "Warning", "BackOff", "kubelet",
			"spec.containers{trace}", "Back-off restarting failed container trace", 22000, time.Minute)},
		read:    fixtureRead("trace", "trace-4711", investigation.RecencyPrevious, pythonTrace...),
		primary: investigation.FindingExitNonZero, analyzed: investigation.FindingApplicationFailure, relation: investigation.RelationPossible,
		findings: []investigation.FindingCode{investigation.FindingRestartBackoff, investigation.FindingApplicationFailure,
			investigation.FindingSameRun},
		next: []investigation.ActionCode{investigation.ActionCheckExitRelation, investigation.ActionReviewReportedFailure},
		forbidden: []investigation.ActionCode{investigation.ActionVerifyProbeEndpoint, investigation.ActionReviewMemoryUsage,
			investigation.ActionVerifyConfigReference, investigation.ActionCheckProbeHealth, investigation.ActionInspectRunLogs},
		limits: []investigation.GapCode{investigation.GapCauseUnverified},
		noText: []string{"probe", "memory", "Secret", "ConfigMap", "NoneType", "compute(", "value + 1", "caused the exit"}})

	// 6: a pending pod whose claim the scheduler reports missing; nothing
	// has run, so there is no log to read.
	pvc := fixturePod("opscart-ai-lab", "missing-pvc-lab", "uid-pvc", nil, corev1.Container{Name: "app", Image: "busybox:1.36"})
	pvc.Spec.NodeName = ""
	pvc.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "opscart-lab-absent-data"}}}}
	pvc.Status.Phase = corev1.PodPending
	pvc.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable"}}
	// The scheduler records through events.k8s.io: the core Event it reads
	// as has no count or timestamps, only eventTime and a series.
	sched := podEventFor(pvc, "ev-sched", "Warning", "FailedScheduling", "default-scheduler", "",
		`0/1 nodes are available: persistentvolumeclaim "opscart-lab-absent-data" not found. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.`,
		0, 30*time.Second)
	sched.EventTime = metav1.NewMicroTime(sched.FirstTimestamp.Time)
	sched.Series = &corev1.EventSeries{Count: 14, LastObservedTime: metav1.NewMicroTime(sched.LastTimestamp.Time)}
	sched.FirstTimestamp, sched.LastTimestamp = metav1.Time{}, metav1.Time{}
	out = append(out, combinedScenario{name: "missing-pvc-lab", subject: standalone("opscart", pvc), pod: pvc,
		events:    []corev1.Event{sched},
		primary:   investigation.FindingUnschedulable,
		forbidden: []investigation.ActionCode{investigation.ActionInspectRunLogs, investigation.ActionConfirmStableRun},
		noText:    []string{"kubectl logs", "log of", "restart the"}})

	// 7: NGINX exits 0 in a restart loop while its liveness probe, which fails
	// at the first failure, gets 404 from a path that does not exist. No
	// Killing event is retained, as in a loop that has run for long; its log holds startup
	// notices and the kubelet's own probe request.
	checkout := fixturePod("payments", "checkout-api-6d8f9c7b5-x2x9q", "uid-checkout", nil,
		corev1.Container{Name: "nginx", Image: "nginx:1.27",
			LivenessProbe: httpProbe("/this-path-does-not-exist", intstr.FromString("http"), 1)})
	checkout.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("nginx", "CrashLoopBackOff", 9,
		endedRun("Completed", 0, 90*time.Second, 60*time.Second, "nginx-8"))}
	out = append(out, combinedScenario{name: "checkout-api", subject: deployment("minikube", "payments", "checkout-api"), pod: checkout,
		events: []corev1.Event{podEventFor(checkout, "ev-live", "Warning", "Unhealthy", "kubelet", "spec.containers{nginx}",
			"Liveness probe failed: HTTP probe failed with statuscode: 404", 27, 5*time.Minute)},
		read:     fixtureRead("nginx", "nginx-8", investigation.RecencyPrevious, nginxStartup...),
		primary:  investigation.FindingProbeRestart,
		findings: []investigation.FindingCode{investigation.FindingExitsSuccessfully, investigation.FindingRestartBackoff},
		forbidden: []investigation.ActionCode{investigation.ActionCompareDeployedRoute, investigation.ActionInspectRunLogs,
			investigation.ActionChangeDependencyRoute},
		limits: []investigation.GapCode{investigation.GapRestartEventMissing},
		noText: []string{"/health", "/ready", "outbound", "dependency route", "is healthy", "application is running"}})
	return out
}
