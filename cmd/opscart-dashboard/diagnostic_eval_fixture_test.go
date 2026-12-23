package main

import (
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// evalPod is the Kubernetes state of one evaluation incident: the pod, its
// events and whether any container run has a log.
func evalPod(profile string, now time.Time) (*corev1.Pod, []corev1.Event, bool) {
	at := func(d time.Duration) metav1.Time { return metav1.NewTime(now.Add(-d)) }
	memory := corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")}
	app := corev1.Container{Name: "app", Image: "registry.example.test/app:1.0", Resources: corev1.ResourceRequirements{Limits: memory, Requests: memory}}
	pod := fixturePod("payments", "payments-0", "fixture-payments-0", nil, app)
	pod.Status.Phase = corev1.PodRunning
	ended := func(container, reason string, exit int32) *corev1.ContainerStateTerminated {
		return &corev1.ContainerStateTerminated{Reason: reason, ExitCode: exit, StartedAt: at(3 * time.Minute),
			FinishedAt: at(2 * time.Minute), ContainerID: "containerd://" + container + "-prev"}
	}
	running := func(container string, ready bool) corev1.ContainerStatus {
		return corev1.ContainerStatus{Name: container, Ready: ready, ContainerID: "containerd://" + container + "-now",
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: at(3 * time.Minute)}}}
	}
	crashed := func(container, reason string, exit int32) corev1.ContainerStatus {
		return waitingStatus(container, "CrashLoopBackOff", 9, ended(container, reason, exit))
	}
	event := func(reason, component, path, message string, count int32) corev1.Event {
		e := podEventFor(pod, "ev-"+reason, "Warning", reason, component, path, message, count, 0)
		e.Name, e.FirstTimestamp, e.LastTimestamp = "ev-"+reason, at(time.Hour), at(150*time.Second)
		return e
	}
	pending := func(status corev1.ContainerStatus) {
		pod.Status.Phase, pod.Status.ContainerStatuses = corev1.PodPending, []corev1.ContainerStatus{status}
	}
	unscheduled := func(message string) []corev1.Event {
		pod.Spec.NodeName, pod.Status.Phase = "", corev1.PodPending
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Reason: "Unschedulable", Message: message}}
		return []corev1.Event{event("FailedScheduling", "default-scheduler", "", message, 14)}
	}
	const probed = "spec.containers{app}"
	switch profile {
	case "unready":
		pod.Spec.Containers[0].ReadinessProbe = httpProbe("/ready", intstr.FromInt32(8080), 3)
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{running("app", false)}
		return pod, []corev1.Event{event("Unhealthy", "kubelet", probed, "Readiness probe failed: HTTP probe failed with statuscode: 503", 40)}, true
	case "liveness":
		pod.Spec.Containers[0].LivenessProbe = httpProbe("/live", intstr.FromInt32(8080), 3)
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{running("app", true)}
		return pod, []corev1.Event{event("Unhealthy", "kubelet", probed, "Liveness probe failed: HTTP probe failed with statuscode: 500", 40)}, true
	case "oom":
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{crashed("app", "OOMKilled", 137)}
		return pod, nil, true
	case "sigkill":
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{crashed("app", "Error", 137)}
		return pod, nil, true
	case "exit0":
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{crashed("app", "Completed", 0)}
		return pod, nil, true
	case "startcmd":
		message := `failed to create containerd task: exec: "/app/serve": stat /app/serve: no such file or directory`
		status := crashed("app", "StartError", 128)
		status.LastTerminationState.Terminated.Message = message
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{status}
		return pod, []corev1.Event{event("Failed", "kubelet", probed, "Error: "+message, 9)}, false
	case "image":
		status := waitingStatus("app", "ImagePullBackOff", 0, nil)
		status.State.Waiting.Message = `Back-off pulling image "registry.example.test/app:1.0"`
		pending(status)
		return pod, []corev1.Event{event("Failed", "kubelet", probed, `Failed to pull image "registry.example.test/app:1.0": manifest for registry.example.test/app:1.0 not found: manifest unknown`, 6)}, false
	case "config":
		status := waitingStatus("app", "CreateContainerConfigError", 0, nil)
		status.State.Waiting.Message = "couldn't find key region in ConfigMap payments/payments-config"
		pending(status)
		return pod, []corev1.Event{event("Failed", "kubelet", probed, "Error: couldn't find key region in ConfigMap payments/payments-config", 6)}, false
	case "mount":
		pending(waitingStatus("app", "ContainerCreating", 0, nil))
		pod.Spec.Volumes = []corev1.Volume{{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "payments-tls"}}}}
		return pod, []corev1.Event{event("FailedMount", "kubelet", "", `MountVolume.SetUp failed for volume "tls" : secret "payments-tls" not found`, 12)}, false
	case "unsched":
		return pod, unscheduled("0/3 nodes are available: 3 Insufficient cpu."), false
	case "unsched-memory":
		return pod, unscheduled("0/3 nodes are available: 3 Insufficient memory."), false
	case "pvc":
		pod.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "orders-data"}}}}
		return pod, unscheduled(`0/1 nodes are available: persistentvolumeclaim "orders-data" not found.`), false
	case "evicted":
		pod.Status.Phase, pod.Status.Reason = corev1.PodFailed, "Evicted"
		pod.Status.Message = "The node was low on resource: ephemeral-storage."
		return pod, []corev1.Event{event("Evicted", "kubelet", "", pod.Status.Message, 1)}, false
	case "init":
		pod.Spec.InitContainers = []corev1.Container{{Name: "prepare", Image: "registry.example.test/prepare:1.0"}}
		pending(waitingStatus("app", "PodInitializing", 0, nil))
		pod.Status.InitContainerStatuses = []corev1.ContainerStatus{crashed("prepare", "Error", 1)}
		return pod, nil, true
	case "sidecar", "mesh":
		healthy, failing := "app", "log-shipper"
		if profile == "mesh" {
			healthy, failing = "istio-proxy", "app"
		}
		pod.Spec.Containers = []corev1.Container{{Name: healthy, Image: "registry.example.test/a:1"}, {Name: failing, Image: "registry.example.test/b:1"}}
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{running(healthy, true), crashed(failing, "Error", 1)}
		return pod, nil, true
	case "crash", "startup-kill":
		pod.Spec.Containers[0].StartupProbe = httpProbe("/actuator/health", intstr.FromInt32(8080), 30)
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{crashed("app", "Error", 1)}
		events := []corev1.Event{event("Unhealthy", "kubelet", probed, "Startup probe failed: HTTP probe failed with statuscode: 500", 60)}
		if profile == "startup-kill" {
			events = append(events, event("Killing", "kubelet", probed, "Container app failed startup probe, will be restarted", 9))
		}
		return pod, events, true
	}
	panic("unknown Kubernetes profile " + profile)
}
