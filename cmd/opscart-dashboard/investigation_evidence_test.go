package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Exercise the operator's first request, including active issue resolution,
// live evidence selection, sanitization and delivery to the provider.
func TestFirstInvestigationProviderEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, status, log, container string
		previous                     bool
		want                         []string
	}{
		{"readiness", "ProbeFailure", "ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404 token=private-sentinel", "app", false, []string{"probe=readiness; probe_http_status=503", "direction=outbound", "route=/v1/catalog status=404", "run=current"}},
		{"lost previous logs", "CrashLoopBackOff", "", "app", true, []string{"run=previous", "empty_log_stream"}},
		{"blocked storage", "PodStartupBlocked", "", "", false, []string{"claim=data", "source_unavailable=not_found", "container_status_not_observed"}},
		{"failed init", "PodStartupBlocked", "Caused by: java.net.ConnectException: connection failed password=private-sentinel", "setup", true, []string{"container=setup; run=previous", "java.net.ConnectException: connection failed password=[REDACTED]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan, db, pod := aiLogSignalsCrashFixture("prod", 0, false, false, 0)
			var event *corev1.Event
			switch tc.name {
			case "readiness":
				pod.Status.ContainerStatuses[0].Ready = false
				event = &corev1.Event{ObjectMeta: metav1.ObjectMeta{Name: "probe", Namespace: pod.Namespace}, InvolvedObject: corev1.ObjectReference{Kind: "Pod", Name: pod.Name, UID: pod.UID}, Type: "Warning", Reason: "Unhealthy", Message: "Readiness probe failed: HTTP probe failed with statuscode: 503"}
			case "blocked storage":
				pod.Status.Phase = corev1.PodPending
				pod.Status.ContainerStatuses = nil
				pod.Spec.Volumes = []corev1.Volume{{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}}}
			case "failed init":
				pod.Status.Phase = corev1.PodPending
				pod.Spec.InitContainers = []corev1.Container{{Name: "setup"}}
				pod.Status.InitContainerStatuses = []corev1.ContainerStatus{{Name: "setup", RestartCount: 1, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}}
			default:
				pod.Status.ContainerStatuses[0].RestartCount = 1
				pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
			}
			scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, scan.report.Timestamp)
			scan.wasteAudit.StalePods[0].Status = tc.status
			inc := &db.incidents["prod"][0]
			inc.IssueType = store.CanonicalIssueType(tc.status)
			inc.Fingerprint = store.WorkloadFingerprintForPod(pod.Namespace, pod.Name, inc.IssueType)
			provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
			srv, _, client := newAILogSignalsTestServer("prod", scan, db, provider, pod)
			srv.incidentEvidenceEnabled = true
			srv.logTransmission = aianalysis.LogTransmissionExcerpts
			if event != nil {
				if _, err := client.CoreV1().Events(pod.Namespace).Create(context.Background(), event, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			reads := 0
			srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, ns, name string, opts *corev1.PodLogOptions) ([]byte, error) {
				reads++
				if opts.Container != tc.container || opts.Previous != tc.previous || ns != pod.Namespace || name != pod.Name {
					t.Fatalf("unexpected log request %s/%s %+v", ns, name, opts)
				}
				return []byte(tc.log), nil
			}
			selections := collectWarRoomAISelections(scan, "prod", db)
			if len(selections) != 1 {
				t.Fatalf("active selections: %d", len(selections))
			}
			r := aiFormPost(t, srv.handleWarRoomAIAnalysis, "/api/warroom/ai-analysis?cluster=prod", url.Values{"issue": {selections[0].Selector}}, "http://example.com")
			if r.Code != 200 || provider.calls != 1 || !provider.requests[0].IncidentInvestigation {
				t.Fatalf("first investigation HTTP %d: %s; calls=%d", r.Code, r.Body.String(), provider.calls)
			}
			if (tc.container == "" && reads != 0) || (tc.container != "" && reads != 1) {
				t.Fatalf("log reads=%d", reads)
			}
			evidence, err := json.Marshal(provider.requests[0].Evidence)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(evidence), want) {
					t.Errorf("missing %q in %s", want, evidence)
				}
			}
			if strings.Contains(string(evidence), "private-sentinel") {
				t.Fatal("private text crossed provider boundary")
			}
		})
	}
}
