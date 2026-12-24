package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

var localT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

const localSecret = "c2VjcmV0LXNob3VsZC1uZXZlci1sZWF2ZS10aGUtcmVhZA"

func localLog(records ...string) []byte {
	var b strings.Builder
	for i, rec := range records {
		b.WriteString(localT0.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano) + " " + rec + "\n")
	}
	return []byte(b.String())
}

func localSubject(cluster, workload string) investigation.Target {
	return investigation.Target{Cluster: cluster, Namespace: "apps", WorkloadKind: "Deployment", WorkloadName: workload}
}

func localPod(name string, inits ...string) *corev1.Pod {
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID("uid-" + name)},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}, {Name: "sidecar"}}}}
	for _, n := range inits {
		pod.Spec.InitContainers = append(pod.Spec.InitContainers, corev1.Container{Name: n})
	}
	return pod
}

func localRead(container string, recency investigation.Recency, records ...string) localLogRead {
	return localLogRead{container: container, recency: recency, data: localLog(records...),
		collectedAt: localT0.Add(time.Hour)}
}

const (
	tokenExpired     = "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: client secret expired"
	tokenSimulated   = "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired"
	tokenUnexplained = "ERROR operation=acquire_token dependency=mock-identity status=401"
)

func mustDiagnose(t *testing.T, subject investigation.Target, pod *corev1.Pod, reads ...localLogRead) localLogDiagnosis {
	t.Helper()
	d, err := diagnoseLocalLogs(subject, pod, reads, localT0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if d.Rule != "" {
		if err := d.Result.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

type localProviderCounter struct{ calls int }

func (p *localProviderCounter) Analyze(context.Context, aianalysis.AnalysisRequest) (*aianalysis.AnalysisResponse, error) {
	p.calls++
	return nil, errors.New("no provider call is expected")
}

func localReader(context.Context, kubernetes.Interface, string, string, *corev1.PodLogOptions) ([]byte, error) {
	return nil, errors.New("local diagnosis reads nothing")
}

// Local reading and interpretation depend only on the local log setting.
// The AI setting, incident evidence and every transmission policy change
// what may leave the process, never what is diagnosed locally, and no
// provider is called.
func TestLocalDiagnosisIndependentOfOutboundPolicy(t *testing.T) {
	cases := []struct {
		name              string
		ai, incident      bool
		policy            aianalysis.LogTransmission
		signals, excerpts bool
	}{
		{"ai disabled", false, false, aianalysis.LogTransmissionOff, false, false},
		{"off", true, true, aianalysis.LogTransmissionOff, false, false},
		{"signals", true, true, aianalysis.LogTransmissionSignals, true, false},
		{"excerpts without incident evidence", true, false, aianalysis.LogTransmissionExcerpts, true, false},
		{"excerpts", true, true, aianalysis.LogTransmissionExcerpts, true, true},
	}
	var first string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			counter := &localProviderCounter{}
			srv := &server{logsEnabled: true, podLogReader: localReader, incidentEvidenceEnabled: tc.incident,
				logTransmission: tc.policy}
			if tc.ai {
				srv.aiProvider = counter
			}
			if !srv.permitsLocalLogReads() || srv.permitsLogSignals() != tc.signals || srv.permitsLogExcerpts() != tc.excerpts {
				t.Fatalf("local %v signals %v excerpts %v", srv.permitsLocalLogReads(), srv.permitsLogSignals(), srv.permitsLogExcerpts())
			}
			d := mustDiagnose(t, localSubject("lab", "api"), localPod("api-1"),
				localRead("app", investigation.RecencyCurrent, "starting", tokenExpired))
			if d.Rule != "token" || d.Result.Outcome != investigation.OutcomeSupported {
				t.Fatalf("rule %q outcome %s", d.Rule, d.Result.Outcome)
			}
			got := fmt.Sprintf("%+v", d.Result)
			if first == "" {
				first = got
			} else if got != first {
				t.Fatal("the local result depends on the outbound policy")
			}
			if counter.calls != 0 {
				t.Fatalf("provider called %d times", counter.calls)
			}
		})
	}
	if srv := (&server{logsEnabled: false, podLogReader: localReader}); srv.permitsLocalLogReads() {
		t.Fatal("local log reads permitted with logs disabled")
	}
}

// The run label is copied from the read, and the latest failure in read
// order, previous run first, decides.
func TestLocalDiagnosisRuns(t *testing.T) {
	pod := localPod("api-1")
	d := mustDiagnose(t, localSubject("lab", "api"), pod,
		localRead("app", investigation.RecencyPrevious, tokenExpired),
		localRead("app", investigation.RecencyCurrent, "starting"))
	if d.Rule != "token" || !strings.Contains(d.Result.Findings[0].Summary, "Container app (previous run)") ||
		d.Result.Findings[0].Target.Recency != investigation.RecencyPrevious {
		t.Fatalf("finding %+v", d.Result.Findings)
	}
	d = mustDiagnose(t, localSubject("lab", "api"), pod,
		localRead("app", investigation.RecencyPrevious, tokenExpired),
		localRead("app", investigation.RecencyCurrent, tokenUnexplained))
	if f := d.Result.Findings[0]; f.Code != investigation.FindingTokenRejected || !strings.Contains(f.Summary, "(current run)") {
		t.Fatalf("finding %+v", f)
	}
}

// An init container is attributed from the pod specification, and failures
// stay bound to the container whose log reported them.
func TestLocalDiagnosisContainers(t *testing.T) {
	pod := localPod("api-1", "token-init")
	d := mustDiagnose(t, localSubject("lab", "api"), pod,
		localRead("token-init", investigation.RecencyCurrent, tokenUnexplained),
		localRead("app", investigation.RecencyCurrent, "waiting for init"))
	if f := d.Result.Findings[0]; !strings.Contains(f.Summary, "Init container token-init") || f.Target.Container != "token-init" {
		t.Fatalf("finding %+v", f)
	}
	if !strings.Contains(d.Result.Recommendations[1].Summary, "init container token-init exits 0") {
		t.Fatalf("verification %+v", d.Result.Recommendations[1])
	}
	d = mustDiagnose(t, localSubject("lab", "api"), pod,
		localRead("app", investigation.RecencyCurrent, tokenExpired),
		localRead("sidecar", investigation.RecencyCurrent, "ready"))
	if f := d.Result.Findings[0]; f.Target.Container != "app" || strings.Contains(f.Summary, "Init") {
		t.Fatalf("finding %+v", f)
	}
}

// A simulated expiry is not treated as real, and an unexplained 401 does not
// establish expiry.
func TestLocalDiagnosisExpiry(t *testing.T) {
	for _, tc := range []struct {
		record string
		code   investigation.FindingCode
	}{
		{tokenExpired, investigation.FindingTokenExpiryReported},
		{tokenSimulated, investigation.FindingTokenRejected},
		{tokenUnexplained, investigation.FindingTokenRejected},
	} {
		d := mustDiagnose(t, localSubject("lab", "api"), localPod("api-1"),
			localRead("app", investigation.RecencyCurrent, tc.record))
		f := d.Result.Findings[0]
		switch {
		case f.Code != tc.code:
			t.Errorf("finding %s, want %s", f.Code, tc.code)
		case tc.record == tokenSimulated && (!strings.Contains(f.Summary, "simulated client secret expiry") ||
			strings.Contains(f.Summary, "reported that the client secret expired")):
			t.Errorf("simulated expiry wording %q", f.Summary)
		case tc.record == tokenUnexplained && strings.Contains(f.Summary, "expir"):
			t.Errorf("unsupported expiry in %q", f.Summary)
		}
	}
}

// Probe failures and inbound 404s never reach the route rule; neither do
// unknown exceptions or empty reads reach any rule.
func TestLocalDiagnosisNoMatchingRule(t *testing.T) {
	for name, read := range map[string]localLogRead{
		"probe 404": localRead("app", investigation.RecencyCurrent,
			`10.0.0.1 - - "GET /this-path-does-not-exist HTTP/1.1" 404 19 "-" "kube-probe/1.30"`,
			"method=GET route=/this-path-does-not-exist status=404"),
		"python exception": localRead("app", investigation.RecencyPrevious, "Traceback (most recent call last):",
			`  File "/app/main.py", line 12, in handler`, `TypeError: can only concatenate str (not "NoneType") to str`),
		"empty": {container: "app", recency: investigation.RecencyCurrent, collectedAt: localT0.Add(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			d := mustDiagnose(t, localSubject("lab", "api"), localPod("api-1"), read)
			if d.Rule != "" {
				t.Fatalf("rule %q matched: %+v", d.Rule, d.Result.Findings)
			}
		})
	}
	d := mustDiagnose(t, localSubject("lab", "api"), localPod("api-1"), localRead("app", investigation.RecencyCurrent,
		"ERROR operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"))
	if d.Rule != "route" {
		t.Fatalf("outbound 404: rule %q", d.Rule)
	}
}

// Each diagnosis is bound to its own subject, and a read for another cluster
// is rejected rather than merged.
func TestLocalDiagnosisIsolation(t *testing.T) {
	a := mustDiagnose(t, localSubject("lab-a", "api"), localPod("api-1"),
		localRead("app", investigation.RecencyCurrent, tokenExpired))
	b := mustDiagnose(t, localSubject("lab-b", "web"), localPod("web-1"),
		localRead("app", investigation.RecencyCurrent, "ready"))
	if a.Rule != "token" || b.Rule != "" {
		t.Fatalf("rules %q %q", a.Rule, b.Rule)
	}
	for _, o := range a.Case.Evidence {
		if o.Target.Cluster != "lab-a" || o.Target.WorkloadName != "api" || o.Target.PodName != "api-1" {
			t.Fatalf("observation target %+v", o.Target)
		}
	}
	mixed := a.Case
	foreign := a.Case.Evidence[0]
	foreign.ID, foreign.Target.Cluster = "foreign.1", "lab-b"
	mixed.Evidence = append(mixed.Evidence, foreign)
	if _, _, err := investigation.DiagnoseToken(mixed); !errors.Is(err, investigation.ErrForeignCluster) {
		t.Fatalf("foreign evidence: %v", err)
	}
}

// Nothing the diagnosis keeps carries a credential or the read's bytes.
func TestLocalDiagnosisRedaction(t *testing.T) {
	read := localRead("app", investigation.RecencyCurrent,
		"ERROR operation=acquire_token dependency=mock-identity status=401 client_secret="+localSecret,
		`{"msg":"failed to acquire token","status":401,"authorization":"Bearer `+localSecret+`"}`)
	d := mustDiagnose(t, localSubject("lab", "api"), localPod("api-1"), read)
	if d.Rule != "token" {
		t.Fatalf("rule %q", d.Rule)
	}
	if dump := fmt.Sprintf("%+v", d); strings.Contains(dump, localSecret) {
		t.Fatal("a credential reached the local diagnosis")
	}
}

// The live harness's guard refuses writes and Secret or ConfigMap reads
// before they leave the process, and passes other reads through.
func TestLiveReadOnlyGuard(t *testing.T) {
	guard := &readOnlyGuard{}
	passed := 0
	rt := guard.wrap(roundTripFunc(func(*http.Request) (*http.Response, error) {
		passed++
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}))
	for _, tc := range []struct {
		method, path string
		ok           bool
	}{
		{http.MethodGet, "/api/v1/namespaces/apps/pods/api-1/log", true},
		{http.MethodGet, "/apis/apps/v1/namespaces/apps/deployments/api", true},
		{http.MethodGet, "/api/v1/namespaces/apps/secrets/creds", false},
		{http.MethodGet, "/api/v1/namespaces/apps/configmaps", false},
		{http.MethodDelete, "/api/v1/namespaces/apps/pods/api-1", false},
		{http.MethodPost, "/api/v1/namespaces/apps/events", false},
	} {
		req, _ := http.NewRequest(tc.method, "https://127.0.0.1:8443"+tc.path, nil)
		resp, err := rt.RoundTrip(req)
		if (err == nil) != tc.ok {
			t.Errorf("%s %s: err %v", tc.method, tc.path, err)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
	if passed != 2 || guard.count() != 6 || len(guard.violations()) != 4 {
		t.Fatalf("passed %d requests %d refused %v", passed, guard.count(), guard.violations())
	}
}

func liveEnv(values map[string]string) func(string) string {
	base := map[string]string{"OPSCART_TEST_CONTEXT": "lab", "OPSCART_TEST_NAMESPACE": "apps",
		"OPSCART_TEST_WORKLOAD": "api", "OPSCART_TEST_ALLOW_LOGS": "true"}
	for k, v := range values {
		base[k] = v
	}
	return func(k string) string { return base[k] }
}

// Deployment stays the default kind; Pod is explicit; a conflicting or
// unsupported kind is refused rather than guessed.
func TestLiveSettingsWorkloadKind(t *testing.T) {
	for _, tc := range []struct {
		env        map[string]string
		kind, name string
		ok         bool
	}{
		{nil, "Deployment", "api", true},
		{map[string]string{"OPSCART_TEST_WORKLOAD_KIND": "Pod", "OPSCART_TEST_WORKLOAD": "trace-lab-1796224596"}, "Pod", "trace-lab-1796224596", true},
		{map[string]string{"OPSCART_TEST_WORKLOAD": "pod/missing-pvc-lab"}, "Pod", "missing-pvc-lab", true},
		{map[string]string{"OPSCART_TEST_WORKLOAD": "Deployment/api"}, "Deployment", "api", true},
		{map[string]string{"OPSCART_TEST_WORKLOAD_KIND": "Pod", "OPSCART_TEST_WORKLOAD": "Deployment/api"}, "", "", false},
		{map[string]string{"OPSCART_TEST_WORKLOAD_KIND": "StatefulSet"}, "", "", false},
		{map[string]string{"OPSCART_TEST_CONTEXT": ""}, "", "", false},
		{map[string]string{"OPSCART_TEST_ALLOW_LOGS": ""}, "", "", false},
	} {
		s, err := parseLiveSettings(liveEnv(tc.env))
		if (err == nil) != tc.ok || (tc.ok && (s.kind != tc.kind || s.workload != tc.name)) {
			t.Errorf("env %v: settings %+v err %v", tc.env, s, err)
		}
	}
}

// Only a pod without owner references is a standalone subject; a name that
// looks generated is no evidence either way.
func TestLiveStandalonePod(t *testing.T) {
	pod := localPod("trace-lab-1796224596")
	if err := standalonePod(pod); err != nil {
		t.Fatal(err)
	}
	pod.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "trace-lab-1796224596"}}
	if err := standalonePod(pod); err == nil {
		t.Fatal("a controlled pod was accepted as standalone")
	}
}

func terminated(id string) *corev1.ContainerStateTerminated {
	return &corev1.ContainerStateTerminated{ContainerID: id, ExitCode: 1}
}

// Runs are identified by the container IDs the status reports. While a
// container waits to restart, a current read would return the previous run,
// so only the previous run is read.
func TestLiveRuns(t *testing.T) {
	running := corev1.ContainerStatus{ContainerID: "docker://b", RestartCount: 3,
		State:                corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		LastTerminationState: corev1.ContainerState{Terminated: terminated("docker://a")}}
	crashLoop := corev1.ContainerStatus{ContainerID: "docker://a", RestartCount: 4,
		State:                corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: terminated("docker://a")}}
	completedInit := corev1.ContainerStatus{ContainerID: "docker://c",
		State: corev1.ContainerState{Terminated: terminated("docker://c")}}
	notStarted := corev1.ContainerStatus{State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "PodInitializing"}}}
	for name, tc := range map[string]struct {
		status corev1.ContainerStatus
		want   []liveRun
		note   bool
	}{
		"running after restarts": {running, []liveRun{{investigation.RecencyPrevious, true, "docker://a"},
			{investigation.RecencyCurrent, false, "docker://b"}}, false},
		"crash loop back-off": {crashLoop, []liveRun{{investigation.RecencyPrevious, true, "docker://a"}}, true},
		"completed init":      {completedInit, []liveRun{{investigation.RecencyCurrent, false, "docker://c"}}, false},
		"not started":         {notStarted, nil, true},
	} {
		runs, note := liveRuns(tc.status)
		if !slices.Equal(runs, tc.want) || (note != "") != tc.note {
			t.Errorf("%s: runs %+v note %q", name, runs, note)
		}
	}
	restarted := running
	restarted.RestartCount, restarted.ContainerID = 4, "docker://d"
	if runIdentity(running) == runIdentity(restarted) || runIdentity(running) != runIdentity(running) {
		t.Fatal("a restart between status reads was not detected")
	}
}

// A standalone pod's init container is attributed from its own pod spec, and
// each observation carries the run's container ID.
func TestLocalDiagnosisStandalonePodInit(t *testing.T) {
	pod := localPod("init-identity-401-lab", "fetch-token")
	subject := investigation.Target{Cluster: "lab", Namespace: "apps", WorkloadKind: "Pod",
		WorkloadName: pod.Name, WorkloadUID: string(pod.UID)}
	read := localRead("fetch-token", investigation.RecencyPrevious, tokenUnexplained)
	read.containerID = "docker://a"
	d := mustDiagnose(t, subject, pod, read)
	f := d.Result.Findings[0]
	if d.Rule != "token" || !strings.Contains(f.Summary, "Init container fetch-token (previous run)") ||
		f.Target.WorkloadKind != "Pod" || f.Target.Run.ContainerID != "docker://a" {
		t.Fatalf("finding %+v", f)
	}
}
