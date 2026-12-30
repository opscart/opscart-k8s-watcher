package main

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// labScenario is one scenario of the opscart-lab namespace as it was observed
// on 2026-12-29: the shape of its log and what Kubernetes reported. It is no
// capture: names, addresses and accounts are made up and repeats are shortened.
type labScenario struct {
	name     string
	log      []string // the application's lines in the run that is read
	state    labState
	reason   string // termination reason of the last run that ended
	exit     int32
	live     bool     // a liveness probe fails with 404
	local    []string // the local diagnosis says
	unsaid   []string // the local diagnosis does not claim
	strict   []string // the evidence sent holds, in this order, per mode
	balanced []string
}

type labState int

const (
	labBackoff labState = iota // waits to restart; its previous run is read
	labEnded                   // just ended; no earlier run is retained
	labUnready                 // runs and fails readiness; an earlier run ended
)

func labRepeat(n int, line string) []string { return slices.Repeat([]string{line}, n) }

const (
	labUnproven = "Not established: whether this failure caused the restarts."
	labBroker   = "WARN NetworkClient - [Consumer clientId=consumer-1, groupId=batch] Connection to node -1 (broker.queue.svc/10.96.0.20:9092) could not be established. Broker may not be available."
	labRefused  = "Error: connect ECONNREFUSED 10.96.0.30:6379"
)

var (
	labNodeStack = []string{labRefused, "    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1638:16) {", "  errno: -111,", "  code: 'ECONNREFUSED',",
		"  syscall: 'connect',", "  address: '10.96.0.30',", "  port: 6379", "}"}
	labNoExcerpt = []string{"observed=no_shareable_diagnostic_excerpt"}
	labKeyError  = []string{"\nKeyError: 'KAFKA_BROKERS'"}
	labCert      = []string{"container=app; run=current", "log_position=before_unexamined_records", "Failed to load signing certificate: /certs/tls.crt not found"}
	labProbe     = []string{"probe=liveness; probe_http_status=404", "liveness_path=/this-path-does-not-exist",
		"\n2026/12/20 11:57:59 [error] ", "/this-path-does-not-exist\" failed (2: No such file or directory)"}
	labMemory = []string{"last_termination_reason=OOMKilled; last_termination_exit_code=137", "memory_request=32Mi", "memory_limit=64Mi", labNoExcerpt[0]}
	labQueue  = []string{"container=app; run=current", "\nWARN NetworkClient - [", "groupId=batch] Connection to node -1 ([HOST_", ":9092) could not be established. Broker may not be available."}
	labPool   = []string{"\nTraceback (most recent call last):", "\nRuntimeError: Cannot acquire connection from pool: timeout after 30000ms (active=10 idle=0 waiting=24)", "\n[earlier in the log]\n", "Failed to send metrics to "}
)

var labScenarios = []labScenario{
	// The server stops cleanly when the kubelet ends it for its probe.
	{name: "S1 probe path", log: []string{"/docker-entrypoint.sh: Configuration complete; ready for start up", "2026/12/20 11:57:53 [notice] 1#1: start worker processes",
		`2026/12/20 11:57:59 [error] 33#33: *1 open() "/usr/share/nginx/html/this-path-does-not-exist" failed (2: No such file or directory), client: 10.244.0.1, server: localhost, request: "GET /this-path-does-not-exist HTTP/1.1", host: "10.244.0.9:80"`,
		`10.244.0.1 - - [20/Dec/2026:11:57:59 +0000] "GET /this-path-does-not-exist HTTP/1.1" 404 153 "-" "kube-probe/1.35" "-"`,
		"2026/12/20 11:58:00 [notice] 1#1: signal 3 (SIGQUIT) received, shutting down", "2026/12/20 11:58:00 [notice] 33#33: gracefully shutting down",
		"2026/12/20 11:58:00 [notice] 1#1: worker process 33 exited with code 0", "2026/12/20 11:58:00 [notice] 1#1: exit"},
		reason: "Completed", live: true,
		local: []string{"liveness probe HTTP 404 at /this-path-does-not-exist", "no Killing event"}, strict: labProbe, balanced: labProbe},
	{name: "S2 missing env", log: []string{"INFO starting consumer v1.4.2", "Traceback (most recent call last):", `  File "<string>", line 4, in <module>`,
		`  File "<frozen os>", line 715, in __getitem__`, "KeyError: 'KAFKA_BROKERS'"},
		reason: "Error", exit: 1, local: []string{"KAFKA_BROKERS is not set on container app"}, strict: labKeyError, balanced: labKeyError},
	{name: "S3 refused connection", log: append([]string{"api listening on 3000"}, labNodeStack...),
		reason: "Error", exit: 1, local: []string{"10.96.0.30 refused the connection", "ECONNREFUSED", labUnproven}, unsaid: []string{"endpoint"},
		strict: []string{"\nError: connect ECONNREFUSED [IP_", "]:6379"}, balanced: []string{"\nError: connect ECONNREFUSED 10.96.x.x [IP-1]:6379"}},
	{name: "S4 database login", log: []string{"INFO worker starting", `psql: error: connection to server at "main-db" (10.96.0.40), port 5432 failed: FATAL:  password authentication failed for user "devuser"`},
		reason: "Error", exit: 2, local: []string{"authentication failed", labUnproven},
		strict:   []string{"\npsql: error: connection to server at \"[HOST_", "port 5432 failed: FATAL:  password authentication failed for user \"[USER_"},
		balanced: []string{"(10.96.x.x [IP-1]), port 5432 failed: FATAL:  password authentication failed for user \"dev*** [USER-1]\""}},
	// Logged once at startup, then only health checks for as long as it runs.
	{name: "S5 early error", log: append([]string{"INFO signer starting", "ERROR c.e.app.SigningConfig - Failed to load signing certificate: /certs/tls.crt not found",
		"WARN c.e.app.SigningConfig - Signing disabled; signature requests will fail"}, labRepeat(20000, "INFO GET /healthz 200 2ms")...),
		state: labUnready, reason: "Error", exit: 137,
		local:  []string{"/certs/tls.crt not found", "Not established: whether this failure caused the readiness failure or the restarts."},
		unsaid: []string{"was oomkilled"}, strict: labCert, balanced: labCert},
	{name: "S6 unavailable broker", log: append([]string{"INFO AppInfoParser - Kafka version: 3.6.1"}, labRepeat(1500, labBroker)...),
		state: labUnready, reason: "Error", exit: 137,
		local: []string{"broker.queue.svc is unavailable", "Not established: whether this failure caused the readiness failure or the restarts."}, strict: labQueue, balanced: labQueue},
	// An unrelated exporter fails before the failure that ends the run.
	{name: "S7 noise then fatal", log: slices.Concat([]string{"INFO api starting", "ERROR c.e.metrics.Reporter - Failed to send metrics to metrics-exporter:9125: Connection refused"},
		labRepeat(40, "INFO GET /orders/1000 200 12ms"), []string{"Traceback (most recent call last):", `  File "<string>", line 7, in <module>`,
			"RuntimeError: Cannot acquire connection from pool: timeout after 30000ms (active=10 idle=0 waiting=24)"}),
		state: labEnded, reason: "Error", exit: 1,
		local: []string{"Unhandled RuntimeError", "Cannot acquire connection from pool: timeout after 30000ms", labUnproven}, strict: labPool, balanced: labPool},
	{name: "S8 out of memory", log: []string{"INFO report builder starting"},
		reason: "OOMKilled", exit: 137, local: []string{"OOMKilled", "64Mi", "how the last of its 6 runs ended"}, unsaid: []string{"leak", "repeatedly"}, strict: labMemory, balanced: labMemory},
}

// newLabHarness serves the scenario's pod, whose log is read as the kubelet
// serves it. The observed pods have no proxy; proxied puts one first.
func newLabHarness(t *testing.T, s labScenario, proxied bool) (*evidenceHarness, *corev1.Pod, string) {
	t.Helper()
	ended := endedRun(s.reason, s.exit, 3*time.Minute, 2*time.Minute, "app-prev")
	app := waitingStatus("app", "CrashLoopBackOff", 5, ended)
	switch s.state {
	case labEnded:
		ended.ContainerID = "containerd://app-now"
		app = corev1.ContainerStatus{Name: "app", RestartCount: 5, ContainerID: ended.ContainerID, State: corev1.ContainerState{Terminated: ended}}
	case labUnready:
		app = kubeRunningStatus("app", false, 90*time.Second, 5)
		app.LastTerminationState.Terminated = ended
	}
	scan, db, pod := aiLogSignalsCrashFixture("prod", 5, true, false, 0)
	spec := corev1.Container{Name: "app", Resources: corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("32Mi")}, Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")}}}
	event := func(name, message string) corev1.Event {
		e := podEventFor(pod, name, "Warning", "Unhealthy", "kubelet", "spec.containers{app}", message, 15, time.Minute)
		e.Name = name
		return e
	}
	var events []corev1.Event
	if s.live {
		spec.LivenessProbe = httpProbe("/this-path-does-not-exist", intstr.FromInt32(80), 1)
		events = append(events, event("ev-live", "Liveness probe failed: HTTP probe failed with statuscode: 404"))
	}
	if s.state == labUnready {
		spec.ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"false"}}}, PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: 3}
		events = append(events, event("ev-ready", "Readiness probe failed: "))
	}
	pod.Spec.Containers, pod.Status.ContainerStatuses = []corev1.Container{spec}, []corev1.ContainerStatus{app}
	if proxied {
		pod.Spec.Containers = append([]corev1.Container{{Name: istioProxyContainerName}}, pod.Spec.Containers...)
		pod.Status.ContainerStatuses = append([]corev1.ContainerStatus{healthy(istioProxyContainerName)}, app)
	}
	scan.wasteAudit = analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}, PodWarningEvents: events}, 7, kubeNow)
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, scan.report.Timestamp)
	issue := collectWarRoomIssues(scan, 0)[0]
	db.incidents["prod"][0].IssueType = issue.Type
	db.incidents["prod"][0].Fingerprint = store.WorkloadFingerprintForPod(pod.Namespace, pod.Name, issue.Type)
	h := newEvidenceHarnessFor(t, scan, db, pod, "")
	log := &kubeletLog{at: ago(3 * time.Minute).Time}
	log.add(s.log...)
	h.readLog = func(o *corev1.PodLogOptions) string {
		if o.Container == istioProxyContainerName {
			return stampedLog(choiceProxyLog)
		}
		return string(serveLog(log.Bytes(), o))
	}
	for i := range events {
		if _, err := h.client.CoreV1().Events(pod.Namespace).Create(context.Background(), &events[i], metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return h, pod, issue.Type
}

// labDiagnosis is the text of the local diagnosis of the run that is read.
func labDiagnosis(t *testing.T, h *evidenceHarness, pod *corev1.Pod, issueType string, previous bool) string {
	t.Helper()
	id := "containerd://app-now"
	if previous {
		id = "containerd://app-prev"
	}
	owners := h.srv.getState("prod").scan.ownershipIndex()
	label, _ := investigationIdentityLabels(newOwnerResolver(h.client, owners).identify(pod), pod.Name)
	inv, err := h.srv.investigateLocalLogs(context.Background(), h.client, owners, localLogRequest{cluster: "prod", namespace: pod.Namespace,
		pod: pod.Name, podUID: string(pod.UID), workload: label, container: "app", containerID: id, previous: previous})
	if err != nil {
		t.Fatal(err)
	}
	view := h.srv.localView("prod", inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, investigation.LogsRequested)
	body := renderPanel(t, newIntelligencePanel(view, issueType, investigationPageData{ContainerName: "app"}, true))
	return meshText(html.UnescapeString(body))
}

// missingInOrder is the first of parts that text does not hold after the
// ones before it.
func missingInOrder(text string, parts []string) string {
	for _, p := range parts {
		_, rest, ok := strings.Cut(text, p)
		if !ok {
			return p
		}
		text = rest
	}
	return ""
}

// The page, the preview and the request are about the application's run that
// failed. What a provider receives is what was previewed, and says why the
// scenario failed as far as its evidence does.
func TestLaboratoryRequests(t *testing.T) {
	for _, s := range labScenarios {
		for mode, want := range map[aianalysis.DisclosureMode][]string{aianalysis.DisclosureStrict: s.strict, aianalysis.DisclosureBalanced: s.balanced} {
			for _, proxied := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s %s proxied=%v", s.name, mode, proxied), func(t *testing.T) { checkLabRequest(t, s, mode, want, proxied) })
			}
		}
	}
}

func checkLabRequest(t *testing.T, s labScenario, mode aianalysis.DisclosureMode, want []string, proxied bool) {
	var sent []string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = append(sent, string(body))
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer sink.Close()
	h, pod, issueType := newLabHarness(t, s, proxied)
	h.srv.disclosureMode = mode
	h.srv.aiProvider = previewProvider(t, sink.URL, "gpt-4.1-mini")
	if page, _ := shownContainer(t, h, pod, "", issueType); page != "app" {
		t.Errorf("the page shows %s", page)
	}
	reads := h.reads
	preview := h.preview(t)
	if h.reads == reads || len(sent) != 0 {
		t.Errorf("preview made %d reads and %d requests", h.reads-reads, len(sent))
	}
	previous := s.state == labBackoff
	for _, o := range h.options[reads:] {
		if o.Container != "app" || o.Previous != previous || o.LimitBytes == nil {
			t.Errorf("preview read %+v", o)
		}
	}
	var evidence strings.Builder
	for _, i := range preview.Items {
		evidence.WriteString(i.Details + "\n")
	}
	if lacks := missingInOrder(evidence.String(), want); lacks != "" {
		t.Errorf("the preview lacks %q:\n%s", lacks, evidence.String())
	}
	h.investigate(preview.SnapshotID)
	if len(sent) != 1 || sent[0] != preview.Disclosure.Body {
		t.Fatalf("%d requests, or one that differs from the preview", len(sent))
	}
	for _, private := range []string{"10.96.0.", "10.244.0.", "devuser", "main-db", "metrics-exporter", "broker.queue", "worker starting", "builder starting", "/healthz", "/orders/", "listener closed"} {
		if strings.Contains(sent[0], private) {
			t.Errorf("the request holds %q", private)
		}
	}
	local := labDiagnosis(t, h, pod, issueType, previous)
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
}
