package main

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// labScenario is a synthetic equivalent of one scenario of the opscart-lab
// namespace, written from its description. It is no capture of the cluster:
// log lines, addresses and accounts are made up.
type labScenario struct {
	name     string
	log      string
	reason   string // termination reason
	exit     int32
	probe    bool     // a liveness probe fails with 404
	local    []string // the local diagnosis says
	unsaid   []string // the local diagnosis does not claim
	strict   []string // the evidence sent holds, per mode
	balanced []string
}

func labNoise(n int) string {
	return strings.Repeat("INFO request handled path=/orders status=200\nWARN slow response path=/orders\n", n)
}

const labUnproven = "Not established: whether this failure caused the restarts."

var (
	labNoExcerpt = []string{"observed=no_shareable_diagnostic_excerpt"}
	labKeyError  = []string{"\nKeyError: 'KAFKA_BROKERS'"}
	labCert      = []string{"\nERROR Failed to load signing certificate: /certs/tls.crt not found"}
	labPool      = []string{"timeout after 30000ms (active=10, idle=0, waiting=24)"}
	labProbe     = []string{"probe=liveness; probe_http_status=404", "liveness_path=/this-path-does-not-exist", labNoExcerpt[0]}
	labMemory    = []string{"last_termination_reason=OOMKilled; last_termination_exit_code=137", "memory_request=32Mi", "memory_limit=64Mi", labNoExcerpt[0]}
)

var labScenarios = []labScenario{
	{name: "S1 probe path", log: "INFO listening on 8080\nINFO GET /this-path-does-not-exist 404\nINFO GET /this-path-does-not-exist 404\nINFO received SIGTERM, shutting down",
		reason: "Error", exit: 143, probe: true,
		local: []string{"Liveness probe failing (HTTP 404)", "HTTP GET /this-path-does-not-exist"}, strict: labProbe, balanced: labProbe},
	{name: "S2 missing env", log: "INFO starting consumer\nTraceback (most recent call last):\n  File \"/app/consumer.py\", line 12, in <module>\n    brokers = os.environ[\"KAFKA_BROKERS\"]\n  File \"<frozen os>\", line 685, in __getitem__\nKeyError: 'KAFKA_BROKERS'",
		reason: "Error", exit: 1, local: []string{"KAFKA_BROKERS is not set on container app"}, strict: labKeyError, balanced: labKeyError},
	{name: "S3 refused connection", log: "INFO starting\nError: connect ECONNREFUSED 10.108.209.224:6379\n    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16)",
		reason: "Error", exit: 1, local: []string{"exits with code 1", "connect ECONNREFUSED 10.108.209.224:6379"}, unsaid: []string{"endpoint"},
		strict: []string{"\nError: connect ECONNREFUSED [IP_", "]:6379"}, balanced: []string{"\nError: connect ECONNREFUSED 10.108.x.x [IP-1]:6379"}},
	{name: "S4 database login", log: "Starting orders worker\npsql: error: connection to server at \"orders-db\" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user \"devuser\"\nexited with code 2",
		reason: "Error", exit: 2, local: []string{"authentication failed", labUnproven},
		strict:   []string{"\npsql: error: connection to server at \"[HOST_", "port 5432 failed: FATAL:  password authentication failed for user \"[USER_", "\nexited with code 2"},
		balanced: []string{"(10.111.x.x [IP-1]), port 5432 failed: FATAL:  password authentication failed for user \"dev*** [USER-1]\"", "\nexited with code 2"}},
	{name: "S5 early error", log: "ERROR Failed to load signing certificate: /certs/tls.crt not found\n" + labNoise(40),
		reason: "Error", exit: 1, local: []string{"/certs/tls.crt not found", labUnproven}, unsaid: []string{"readiness"}, strict: labCert, balanced: labCert},
	// What the original logs is not known. Warnings alone establish no failure.
	{name: "S6 warnings only", log: strings.Repeat("WARN retrying inventory sync, attempt failed\n", 30),
		reason: "Error", exit: 1, local: []string{"exits with code 1", "recognized no failure it can interpret"}, strict: labNoExcerpt, balanced: labNoExcerpt},
	{name: "S7 noise then fatal", log: labNoise(60) + "FATAL Connection pool acquisition timeout after 30000ms (active=10, idle=0, waiting=24)",
		reason: "Error", exit: 1, local: []string{"Connection pool acquisition timeout after 30000ms", labUnproven}, strict: labPool, balanced: labPool},
	{name: "S8 out of memory", log: "INFO starting\nINFO loading catalog",
		reason: "OOMKilled", exit: 137, local: []string{"OOMKilled", "64Mi"}, unsaid: []string{"leak", "repeatedly"}, strict: labMemory, balanced: labMemory},
}

// newLabHarness serves the scenario's pod: a proxy first, then the crash
// looping application.
func newLabHarness(t *testing.T, s labScenario) (*evidenceHarness, *corev1.Pod, string) {
	t.Helper()
	app := waitingStatus("app", "CrashLoopBackOff", 5, endedRun(s.reason, s.exit, 3*time.Minute, 2*time.Minute, "app-prev"))
	scan, db, pod := aiLogSignalsCrashFixture("prod", 5, true, false, 0)
	pod.Spec.Containers = []corev1.Container{{Name: istioProxyContainerName}, {Name: "app", Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("32Mi")}, Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}}}}
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{healthy(istioProxyContainerName), app}
	var events []corev1.Event
	if s.probe {
		pod.Spec.Containers[1].LivenessProbe = httpProbe("/this-path-does-not-exist", intstr.FromInt32(8080), 3)
		e := podEventFor(pod, "ev-live", "Warning", "Unhealthy", "kubelet", "spec.containers{app}", "Liveness probe failed: HTTP probe failed with statuscode: 404", 15, 2*time.Minute)
		e.Name = "ev-live"
		events = append(events, e)
	}
	publishChoicePod(scan, pod)
	issue := collectWarRoomIssues(scan, 0)[0]
	db.incidents["prod"][0].IssueType = issue.Type
	db.incidents["prod"][0].Fingerprint = store.WorkloadFingerprintForPod(pod.Namespace, pod.Name, issue.Type)
	h := newEvidenceHarnessFor(t, scan, db, pod, "")
	h.readLog = func(o *corev1.PodLogOptions) string {
		if o.Container == istioProxyContainerName {
			return stampedLog(choiceProxyLog)
		}
		return stampedLog(s.log)
	}
	for i := range events {
		if _, err := h.client.CoreV1().Events(pod.Namespace).Create(context.Background(), &events[i], metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return h, pod, issue.Type
}

// labDiagnosis is the text of the local diagnosis of the application's
// previous run.
func labDiagnosis(t *testing.T, h *evidenceHarness, pod *corev1.Pod, issueType string) string {
	t.Helper()
	owners := h.srv.getState("prod").scan.ownershipIndex()
	label, _ := investigationIdentityLabels(newOwnerResolver(h.client, owners).identify(pod), pod.Name)
	inv, err := h.srv.investigateLocalLogs(context.Background(), h.client, owners, localLogRequest{cluster: "prod", namespace: pod.Namespace,
		pod: pod.Name, podUID: string(pod.UID), workload: label, container: "app", containerID: "containerd://app-prev", previous: true})
	if err != nil {
		t.Fatal(err)
	}
	view := h.srv.localView("prod", inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, investigation.LogsRequested)
	body := renderPanel(t, newIntelligencePanel(view, issueType, investigationPageData{ContainerName: "app"}, true))
	return meshText(html.UnescapeString(body))
}

// The page, the preview and the request are about the application's previous
// run. What a provider receives is what was previewed, and says why the
// scenario failed as far as its evidence does.
func TestLaboratoryRequests(t *testing.T) {
	for _, s := range labScenarios {
		for mode, want := range map[aianalysis.DisclosureMode][]string{aianalysis.DisclosureStrict: s.strict, aianalysis.DisclosureBalanced: s.balanced} {
			t.Run(s.name+" "+map[bool]string{true: "balanced", false: "strict"}[mode == aianalysis.DisclosureBalanced], func(t *testing.T) {
				var sent []string
				sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					sent = append(sent, string(body))
					w.WriteHeader(http.StatusBadRequest)
				}))
				defer sink.Close()
				h, pod, issueType := newLabHarness(t, s)
				h.srv.disclosureMode = mode
				h.srv.aiProvider = previewProvider(t, sink.URL, "gpt-4.1-mini")
				if page, _ := shownContainer(t, h, pod, "", issueType); page != "app" {
					t.Errorf("the page shows %s", page)
				}
				reads := h.reads
				preview := h.preview(t)
				if h.reads != reads+1 || h.options[reads].Container != "app" || !h.options[reads].Previous || len(sent) != 0 {
					t.Errorf("preview read %+v and made %d requests", h.options[reads:], len(sent))
				}
				var evidence strings.Builder
				for _, i := range preview.Items {
					evidence.WriteString(i.Details + "\n")
				}
				for _, w := range want {
					if !strings.Contains(evidence.String(), w) {
						t.Errorf("the preview lacks %q:\n%s", w, evidence.String())
					}
				}
				h.investigate(preview.SnapshotID)
				if len(sent) != 1 || sent[0] != preview.Disclosure.Body {
					t.Fatalf("%d requests, or one that differs from the preview", len(sent))
				}
				for _, private := range []string{"10.108.209.224", "10.111.43.219", "devuser", "orders worker", "loading catalog", "slow response", "listener closed"} {
					if strings.Contains(sent[0], private) {
						t.Errorf("the request holds %q", private)
					}
				}
				local := labDiagnosis(t, h, pod, issueType)
				for _, w := range s.local {
					if !strings.Contains(local, w) {
						t.Errorf("the local diagnosis lacks %q: %s", w, local)
					}
				}
				for _, claim := range s.unsaid {
					if strings.Contains(strings.ToLower(local), claim) {
						t.Errorf("the local diagnosis claims %q: %s", claim, local)
					}
				}
				t.Logf("%s\n%s", logEvidence(t, preview), local)
			})
		}
	}
}
