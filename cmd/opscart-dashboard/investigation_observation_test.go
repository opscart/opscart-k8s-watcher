package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

func observationPod(status corev1.ContainerStatus, phase corev1.PodPhase) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "api-1", Namespace: "payments"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status:     corev1.PodStatus{Phase: phase, ContainerStatuses: []corev1.ContainerStatus{status}},
	}
}

func TestContainerObservation(t *testing.T) {
	ended := metav1.NewTime(time.Date(2026, time.December, 18, 16, 55, 10, 0, time.UTC))
	tests := []struct {
		name      string
		pod       *corev1.Pod
		headline  string
		facts     []string
		forbidden []string
	}{
		{
			name: "OOMKilled previous run while waiting in back-off",
			pod: observationPod(corev1.ContainerStatus{
				Name: "app", RestartCount: 7,
				State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137, FinishedAt: ended}},
			}, corev1.PodRunning),
			headline: "Kubernetes is delaying the next restart",
			facts: []string{
				"Container app is waiting (CrashLoopBackOff).",
				"Its previous run ended with OOMKilled · exit code 137 at 2026-12-18 16:55:10 UTC.",
			},
			forbidden: []string{"memory limit", "because"},
		},
		{
			name: "running but not ready",
			pod: observationPod(corev1.ContainerStatus{
				Name: "app", Ready: false,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: ended}},
			}, corev1.PodRunning),
			headline: "Container is running but not ready",
			facts: []string{
				"Container app is running and not ready.",
				"No previous run is reported for this container.",
			},
		},
		{
			name: "image pull back-off",
			pod: observationPod(corev1.ContainerStatus{
				Name:  "app",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
			}, corev1.PodPending),
			headline: "Kubernetes cannot pull the container image",
			facts:    []string{"Container app is waiting (ImagePullBackOff).", "No previous run is reported for this container."},
		},
		{
			name: "missing container status",
			pod: &corev1.Pod{
				Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			},
			headline: "Container status is not reported",
			facts:    []string{"Kubernetes reports no status for container app, so its state, readiness and restarts are unknown."},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := buildInvestigationObservation(tc.pod, "app")
			if got := o.Headline(); got != tc.headline {
				t.Errorf("Headline() = %q, want %q", got, tc.headline)
			}
			got := o.Facts()
			if strings.Join(got, "\n") != strings.Join(tc.facts, "\n") {
				t.Errorf("Facts() = %q, want %q", got, tc.facts)
			}
			for _, word := range tc.forbidden {
				if strings.Contains(strings.ToLower(strings.Join(got, " ")), word) {
					t.Errorf("Facts() infer a cause with %q: %q", word, got)
				}
			}
		})
	}
}

func TestContainerObservationReadinessUnknownStaysUnknown(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}}}
	o := buildInvestigationObservation(pod, "app")
	if o.Ready != "" || o.ReadyLabel() != "Readiness not reported" {
		t.Fatalf("unreported readiness = %q / %q, want unknown", o.Ready, o.ReadyLabel())
	}
}

func TestContainerSpecView(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{
		Name: "app",
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("250m"), corev1.ResourceMemory: resource.MustParse("256Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")},
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromInt32(8080)}},
			PeriodSeconds: 10, FailureThreshold: 3,
		},
		StartupProbe: &corev1.Probe{
			ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"check", "--token", "synthetic-secret"}}},
		},
	}}}}
	spec := buildInvestigationContainerSpec(pod, "app")
	if spec.CPURequest != "250m" || spec.CPULimit != "Not set" || spec.MemoryRequest != "256Mi" || spec.MemoryLimit != "512Mi" {
		t.Fatalf("resources = %+v", spec)
	}
	want := []probeView{
		{Kind: "Readiness", Handler: "HTTP GET /ready on port 8080", Timing: "period 10s · failure threshold 3"},
		{Kind: "Liveness"},
		{Kind: "Startup", Handler: "Exec command (not shown)"},
	}
	for i, probe := range spec.Probes {
		if probe != want[i] {
			t.Errorf("probe %d = %+v, want %+v", i, probe, want[i])
		}
	}
	if buildInvestigationContainerSpec(pod, "missing") != nil {
		t.Error("an unknown container must have no spec view")
	}
}

func TestInvestigationLogPanelUnavailableStates(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		active  bool
		want    string
	}{
		{name: "preview disabled", enabled: false, active: true, want: `data-state="disabled"`},
		{name: "finding not in latest scan", enabled: true, active: false, want: `data-state="inactive"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServer()
			srv.logsEnabled = tc.enabled
			clientset := fake.NewSimpleClientset(multiContainerInvestigationPod())
			srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return clientset, nil }
			if tc.active {
				srv.getState(bogusClusterCtx).scan = activeCrashLoopScan("fraud-detection-abc123", "payments")
			}
			req := httptest.NewRequest(http.MethodGet, "/investigate?cluster="+bogusClusterCtx+"&ns=payments&pod=fraud-detection-abc123&type=crash_loop", nil)
			rec := httptest.NewRecorder()
			srv.handleInvestigationPage(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tc.want) {
				t.Errorf("log panel missing %s", tc.want)
			}
			for _, forbidden := range []string{`id="inv-log-load"`, "/static/investigation_logs.js"} {
				if strings.Contains(body, forbidden) {
					t.Errorf("unavailable log panel must not render %s", forbidden)
				}
			}
			if !strings.Contains(body, "Current observation") || !strings.Contains(body, "Recent events") {
				t.Error("observation and events must remain when logs are unavailable")
			}
		})
	}
}
