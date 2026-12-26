package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// probeLoopEvidence is the captured evidence of an nginx pod in a restart
// loop: its liveness probe requests a path that does not exist. Addresses,
// names and identifiers are anonymized (testdata/liveness_probe_404).
func probeLoopEvidence(t *testing.T) (*corev1.Pod, []corev1.Event, localLogRead, time.Time) {
	t.Helper()
	load := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "liveness_probe_404", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var pod corev1.Pod
	var events corev1.EventList
	if err := json.Unmarshal(load("pod.json"), &pod); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(load("events.json"), &events); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 17, 21, 0, 0, time.UTC)
	last := pod.Status.ContainerStatuses[0].LastTerminationState.Terminated
	return &pod, events.Items, localLogRead{container: "app", containerID: last.ContainerID, recency: investigation.RecencyPrevious,
		data: load("previous.txt"), collectedAt: now, outcome: investigation.ReadLines}, now
}

func diagnoseLoop(t *testing.T, pod *corev1.Pod, events []corev1.Event, now time.Time, reads ...localLogRead) (combinedDiagnosis, intelligencePanel) {
	t.Helper()
	subject := deployment("lab", pod.Namespace, "web")
	ev := kubernetesEvidence{pod: pod, events: events, collectedAt: now}
	access := investigation.LogsNotRequested
	if len(reads) > 0 {
		access = investigation.LogsRequested
	}
	d, err := diagnoseCombined(context.Background(), subject, ev, access, reads, now)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{logsEnabled: true, podLogReader: localReader, kubectlContexts: map[string]string{"lab": "lab"}}
	v := srv.localView("lab", pod, fixtureIdentity(subject), ev, d, access)
	return d, newIntelligencePanel(v, "crash_loop", investigationPageData{}, true)
}

func withoutEvents(events []corev1.Event, reasons ...string) []corev1.Event {
	var out []corev1.Event
	for _, e := range events {
		keep := true
		for _, r := range reasons {
			keep = keep && e.Reason != r
		}
		if keep {
			out = append(out, e)
		}
	}
	return out
}

// The captured loop is diagnosed as the probe's, from Kubernetes alone and
// with the log, whichever of its events Kubernetes still retains.
func TestProbeLoopEvidence(t *testing.T) {
	const headline = "Probable: liveness probe HTTP 404 at /this-path-does-not-exist causes the restarts"
	pod, events, read, now := probeLoopEvidence(t)
	for name, tc := range map[string]struct {
		events []corev1.Event
		reads  []localLogRead
	}{
		"kubernetes only":           {events, nil},
		"with logs":                 {events, []localLogRead{read}},
		"no killing event":          {withoutEvents(events, "Killing"), nil},
		"no killing event, logs":    {withoutEvents(events, "Killing"), []localLogRead{read}},
		"no probe event, with logs": {withoutEvents(events, "Killing", "Unhealthy"), []localLogRead{read}},
	} {
		t.Run(name, func(t *testing.T) {
			d, p := diagnoseLoop(t, pod, tc.events, now, tc.reads...)
			f := d.Local.Result.Findings[0]
			if p.Headline != headline || f.Certainty != investigation.CertaintyProbable || p.FromLogs {
				t.Fatalf("headline %q, %+v", p.Headline, f)
			}
			if !strings.HasPrefix(p.Caveat, "Probable, not confirmed: no Killing event") || !strings.Contains(p.Action.Summary, "correct the probe's path, or add that endpoint") {
				t.Errorf("caveat %q action %q", p.Caveat, p.Action.Summary)
			}
			logged := false
			for _, id := range f.Support {
				logged = logged || strings.HasPrefix(id, "log1.probe")
			}
			if logged != (len(tc.reads) > 0) || p.LogNotice != "" || p.Output != nil {
				t.Errorf("support %v notice %q output %+v", f.Support, p.LogNotice, p.Output)
			}
			for _, x := range d.Local.Result.Findings {
				if x.Code == investigation.FindingApplicationFailure || x.Code == investigation.FindingProbeEarlier {
					t.Errorf("unexpected %s: %s", x.Code, x.Summary)
				}
			}
			if text := panelText(renderPanel(t, p)); strings.Contains(text, "10.0.0.") {
				t.Errorf("an address is shown: %s", text)
			}
		})
	}
}

// The probe card agrees with the diagnosis: a failure of the probe that the
// pattern names supports it, and any other earlier failure stays apart.
func TestProbeCardOfProbeLoop(t *testing.T) {
	const apart, supports = "not evidence about the latest restart", "It supports the diagnosis that this probe probably causes the restarts."
	card := func(t *testing.T, pod *corev1.Pod, events []corev1.Event, now time.Time) string {
		t.Helper()
		subject := deployment("lab", pod.Namespace, "web")
		srv := &server{logsEnabled: true, podLogReader: localReader, kubectlContexts: map[string]string{"lab": "lab"}}
		v := srv.pageLocalDiagnosis("lab", pod, fixtureIdentity(subject), events, nil, now)
		e := buildFailureEvidence(store.IssueProbeFailure, pod, "app", events, true, now)
		e.supportDiagnosis(v, "app")
		return strings.Join(e.Notes, " ")
	}
	pod, events, _, now := probeLoopEvidence(t)
	if note := card(t, pod, events, now); strings.Contains(note, apart) || !strings.Contains(note, supports) || !strings.HasPrefix(note, "Last observed 2026-12-25 16:46:15 UTC") {
		t.Errorf("attributed: %q", note)
	}

	// The run is too short for three failures: nothing is attributed.
	slow := pod.DeepCopy()
	slow.Spec.Containers[0].LivenessProbe.FailureThreshold = 3
	slow.Spec.Containers[0].LivenessProbe.PeriodSeconds = 10
	if note := card(t, slow, events, now); !strings.Contains(note, apart) || strings.Contains(note, supports) {
		t.Errorf("not attributed: %q", note)
	}

	// The newest failure is of the readiness probe, which restarts nothing.
	other := pod.DeepCopy()
	other.Spec.Containers[0].ReadinessProbe = other.Spec.Containers[0].LivenessProbe.DeepCopy()
	var ready corev1.Event
	for _, e := range events {
		if e.Reason == "Unhealthy" {
			ready = *e.DeepCopy()
		}
	}
	ready.Name, ready.UID, ready.Message = "readiness", "readiness", strings.Replace(ready.Message, "Liveness", "Readiness", 1)
	ready.LastTimestamp.Time = ready.LastTimestamp.Add(time.Minute)
	if note := card(t, other, append(events[:len(events):len(events)], ready), now); !strings.Contains(note, apart) || strings.Contains(note, supports) {
		t.Errorf("another probe: %q", note)
	}
}

// Only the presence of a User-Agent header reaches the log reader.
func TestProbeAgentHeader(t *testing.T) {
	pod, _, read, now := probeLoopEvidence(t)
	for header, want := range map[string]bool{"": false, "Accept": false, "user-agent": true} {
		p := pod.DeepCopy()
		if header != "" {
			p.Spec.Containers[0].LivenessProbe.HTTPGet.HTTPHeaders = []corev1.HTTPHeader{{Name: header, Value: "health/1"}}
		}
		got := logContext(kubernetesEvidence{pod: p, collectedAt: now}, read, investigation.Target{}, "log1").Probes
		if len(got) != 1 || got[0].CustomAgent != want {
			t.Errorf("header %q: %+v", header, got)
		}
	}
}

// A pod of the same name with another UID shares nothing with these events:
// its probes may differ.
func TestProbeLoopOfReplacedPod(t *testing.T) {
	pod, events, _, now := probeLoopEvidence(t)
	pod.UID = "00000000-0000-4000-8000-000000000009"
	d, _ := diagnoseLoop(t, pod, events, now)
	if f := d.Local.Result.Findings[0]; f.Code != investigation.FindingExitsSuccessfully || f.Certainty != "" {
		t.Errorf("primary %+v", f)
	}
}

// failedPod exits 1 in a loop, with the environment env and envFrom.
func failedPod(env []corev1.EnvVar, from ...corev1.EnvFromSource) *corev1.Pod {
	pod := fixturePod("lab", "worker-1", "uid-worker-1", nil, corev1.Container{Name: "app", Image: "python:3.12-slim", Env: env, EnvFrom: from})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "CrashLoopBackOff", 8,
		endedRun("Error", 1, 2*time.Minute, 110*time.Second, "worker-7"))}
	return pod
}

func environTrace(key string) []string {
	return []string{"INFO worker starting", "Traceback (most recent call last):", `  File "<string>", line 4, in <module>`,
		`  File "<frozen os>", line 715, in __getitem__`, "KeyError: '" + key + "'"}
}

// The pod specification confirms a missing variable only when the runtime
// reported the lookup and nothing else could define the name.
func TestMissingEnvironmentVariable(t *testing.T) {
	topic := []corev1.EnvVar{{Name: "KAFKA_TOPIC", Value: "orders-value"}}
	configMap := corev1.EnvFromSource{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "worker-config"}}}
	prefixed := configMap
	prefixed.Prefix = "APP_"
	optional := true
	for name, tc := range map[string]struct {
		pod       *corev1.Pod
		log       []string
		certainty investigation.Certainty
		headline  string
		caveat    string
	}{
		"not set": {failedPod(topic), environTrace("KAFKA_BROKERS"), investigation.CertaintyConfirmed,
			"Confirmed: KAFKA_BROKERS is not set on container app", ""},
		"envFrom source": {failedPod(topic, configMap), environTrace("KAFKA_BROKERS"), investigation.CertaintyProbable,
			"Probable: KAFKA_BROKERS is not set on container app", "does not read every source"},
		"envFrom source with another prefix": {failedPod(topic, prefixed), environTrace("KAFKA_BROKERS"), investigation.CertaintyConfirmed,
			"Confirmed: KAFKA_BROKERS is not set on container app", ""},
		"optional reference": {failedPod([]corev1.EnvVar{{Name: "KAFKA_BROKERS", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "worker-config"}, Key: "brokers", Optional: &optional}}}}),
			environTrace("KAFKA_BROKERS"), investigation.CertaintyProbable, "Probable: KAFKA_BROKERS is not set on container app", "does not read every source"},
		"the word environment": {failedPod(topic), []string{"INFO worker starting", "ERROR KAFKA_BROKERS is not set in the environment"}, investigation.CertaintyProbable,
			"Probable: KAFKA_BROKERS is not set on container app", "only sign"},
		"service host": {failedPod(topic), environTrace("LEDGER_SERVICE_HOST"), investigation.CertaintyProbable,
			"Probable: LEDGER_SERVICE_HOST is not set on container app", "does not read every source"},
		"service port": {failedPod(topic), environTrace("LEDGER_PORT"), investigation.CertaintyProbable,
			"Probable: LEDGER_PORT is not set on container app", "does not read every source"},
		"set": {failedPod([]corev1.EnvVar{{Name: "KAFKA_BROKERS", Value: "b"}}), environTrace("KAFKA_BROKERS"), "", "", ""},
		"key of a request body": {failedPod(topic), []string{"INFO worker starting", "Traceback (most recent call last):", `  File "/app/main.py", line 9, in handle`,
			`    order = body["ORDER_ID"]`, "KeyError: 'ORDER_ID'"}, "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			read := fixtureRead("app", "worker-7", investigation.RecencyPrevious, tc.log...)
			d, p := diagnoseLoop(t, tc.pod, nil, kubeNow, *read)
			f := d.Local.Result.Findings[0]
			if f.Code != investigation.FindingApplicationFailure || f.Certainty != tc.certainty {
				t.Fatalf("certainty %q of %s: %s", f.Certainty, f.Code, f.Summary)
			}
			if tc.certainty == "" {
				if strings.Contains(p.Headline, "not set") {
					t.Errorf("headline %q", p.Headline)
				}
				return
			}
			if p.Headline != tc.headline || !strings.Contains(p.Caveat, tc.caveat) {
				t.Errorf("headline %q caveat %q", p.Headline, p.Caveat)
			}
			// A confirmed finding is labelled so and carries no generic doubt.
			confirmed := tc.certainty == investigation.CertaintyConfirmed
			body := renderPanel(t, p)
			text := panelText(body)
			if (p.OutcomeLabel == "Confirmed") != confirmed || strings.Contains(body, `data-outcome="diagnosis_confirmed"`) != confirmed ||
				strings.Contains(text, "Partial diagnosis") == confirmed {
				t.Errorf("badge %q (%s)", p.OutcomeLabel, p.Outcome)
			}
			for _, note := range []string{"does not interpret this kind of failure", "Not established: whether this failure caused"} {
				if confirmed && strings.Contains(text, note) {
					t.Errorf("a confirmed finding says %q", note)
				}
			}
			if !confirmed && !strings.Contains(p.Caveat, "Not established: whether this failure caused the restarts.") {
				t.Errorf("caveat %q", p.Caveat)
			}
			if name == "envFrom source" && (!strings.Contains(f.Summary, "ConfigMap worker-config, whose keys OpsCart cannot read with its current permissions") ||
				!strings.Contains(p.Action.Summary, "ConfigMap worker-config")) {
				t.Errorf("summary %q action %q", f.Summary, p.Action.Summary)
			}
			if strings.Contains(text, "orders-value") {
				t.Error("a variable's value is shown")
			}
		})
	}
}

// A confirmed failure that nothing handled is a supported link to the error
// exit of its run. Any weaker case keeps the open question.
func TestConfirmedFailureEndsRun(t *testing.T) {
	const open = "Whether one caused the other is not verified"
	exit := func(code int32, reason string) *corev1.Pod {
		pod := failedPod(nil)
		run := pod.Status.ContainerStatuses[0].LastTerminationState.Terminated
		run.ExitCode, run.Reason = code, reason
		return pod
	}
	optional := failedPod(nil, corev1.EnvFromSource{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "worker-config"}}})
	missing := environTrace("KAFKA_BROKERS")
	for name, tc := range map[string]struct {
		pod  *corev1.Pod
		log  []string
		want investigation.Relationship
	}{
		"exit 1":                 {exit(1, "Error"), missing, investigation.RelationSupported},
		"killed":                 {exit(137, "Error"), missing, investigation.RelationPossible},
		"work after the failure": {exit(1, "Error"), append(missing[:len(missing):len(missing)], "INFO GET /v1/orders/7 200 12ms", "INFO GET /v1/orders/8 200 9ms"), investigation.RelationPossible},
		"only probable":          {optional, missing, investigation.RelationPossible},
		"unhandled, unconfirmed": {exit(1, "Error"), []string{"INFO worker starting", "Traceback (most recent call last):", `  File "/app/main.py", line 9, in run`, "ValueError: ledger closed"}, investigation.RelationPossible},
	} {
		t.Run(name, func(t *testing.T) {
			d, p := diagnoseLoop(t, tc.pod, nil, kubeNow, *fixtureRead("app", "worker-7", investigation.RecencyPrevious, tc.log...))
			if rel := d.Local.Relations; len(rel) != 1 || rel[0].Kind != tc.want {
				t.Fatalf("relations %+v, want %s", rel, tc.want)
			}
			text, supported := panelText(renderPanel(t, p)), tc.want == investigation.RelationSupported
			if strings.Contains(text, open) == supported || strings.Contains(text, "Supported link") != supported {
				t.Errorf("panel: %s", text)
			}
			if supported && (strings.Contains(text, "not shown to be related") || strings.Contains(text, "The cause is not verified")) {
				t.Errorf("a supported link is still doubted: %s", text)
			}
		})
	}
}

// What a diagnosis rests on survives encoding. Only an application's own
// words are kept in memory, and they decide no finding, order or certainty.
func TestDiagnosisFromDecodedObservations(t *testing.T) {
	pod, events, read, now := probeLoopEvidence(t)
	loop, _ := diagnoseLoop(t, pod, events, now, read)
	env, _ := diagnoseLoop(t, failedPod(nil), nil, kubeNow, *fixtureRead("app", "worker-7", investigation.RecencyPrevious, environTrace("KAFKA_BROKERS")...))
	repeated, _ := diagnoseLoop(t, failedPod(nil), nil, kubeNow, *fixtureRead("app", "worker-7", investigation.RecencyPrevious,
		"ERROR could not send metrics to statsd.monitoring: connection refused", "INFO GET /v1/orders 200 12ms",
		"Traceback (most recent call last):", `  File "/app/main.py", line 9, in handle`, "ValueError: ledger closed"))
	cases := []combinedDiagnosis{loop, env, repeated}
	for _, s := range combinedScenarios() {
		if s.read != nil {
			d, _ := combine(t, s, true)
			cases = append(cases, d)
		}
	}
	for _, d := range cases {
		data, err := json.Marshal(d.Case)
		if err != nil {
			t.Fatal(err)
		}
		var c investigation.Case
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		got, err := investigation.DiagnoseLocal(investigation.LocalInput{Case: c, Logs: investigation.LogsRequested, Reads: d.Reads})
		if err != nil {
			t.Fatal(err)
		}
		want := d.Local
		if !reflect.DeepEqual(got.Result.Findings, want.Result.Findings) || !reflect.DeepEqual(got.Decision, want.Decision) ||
			!reflect.DeepEqual(got.Relations, want.Relations) || got.Result.Outcome != want.Result.Outcome {
			t.Errorf("decoded:\n%+v\nin memory:\n%+v", got.Result.Findings, want.Result.Findings)
		}
		for i, a := range got.Result.Recommendations {
			if b := want.Result.Recommendations[i]; a.Code != b.Code || !reflect.DeepEqual(a.Findings, b.Findings) {
				t.Errorf("recommendation %d: %s for %v, want %s for %v", i, a.Code, a.Findings, b.Code, b.Findings)
			}
		}
	}
}

// A handled 404 in a ready container is no failure; a pool that runs out
// after ordinary requests leads over the metrics error before them.
func TestWorkAfterFailure(t *testing.T) {
	ready := fixturePod("lab", "shop-1", "uid-shop-1", nil, corev1.Container{Name: "app", Image: "shop:1"})
	ready.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", true, 20*time.Minute, 0)}
	handled := fixtureRead("app", "app-now", investigation.RecencyCurrent, "INFO shop started",
		"ERROR c.e.web.ErrorHandler - Resource not found: order 1001 (returned 404)", "ERROR c.e.web.ErrorHandler - Resource not found: order 1002 (returned 404)")
	handled.containerID = ready.Status.ContainerStatuses[0].ContainerID
	d, p := diagnoseLoop(t, ready, nil, kubeNow, *handled)
	if d.Local.Matched && d.Local.Result.Findings[0].Code == investigation.FindingApplicationFailure {
		t.Errorf("headline %q", p.Headline)
	}

	lines := []string{"INFO orders-api starting", "ERROR could not send metrics to statsd.monitoring:8125: connection refused"}
	for range 10 {
		lines = append(lines, "INFO GET /orders/7 200 12ms")
	}
	lines = append(lines, "Traceback (most recent call last):", `  File "/app/pool.py", line 9, in acquire`, "RuntimeError: connection pool exhausted: 10 of 10 in use")
	d, p = diagnoseLoop(t, failedPod(nil), nil, kubeNow, *fixtureRead("app", "worker-7", investigation.RecencyPrevious, lines...))
	if o := d.Local.Result.Findings[0]; !strings.Contains(o.Summary, "RuntimeError") {
		t.Errorf("primary %s", o.Summary)
	}
}
