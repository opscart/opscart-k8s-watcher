package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// TestKubernetesDiagnosisWithoutAI is the offline acceptance run: the seven
// workload scenarios diagnosed from Kubernetes evidence alone, with AI and
// log viewing disabled, printing each report.
func TestKubernetesDiagnosisWithoutAI(t *testing.T) {
	counter := &localProviderCounter{}
	srv := &server{logsEnabled: false, aiProvider: counter, podLogReader: localReader,
		logTransmission: aianalysis.LogTransmissionOff}
	if srv.permitsLocalLogReads() || srv.permitsLogSignals() || srv.permitsLogExcerpts() {
		t.Fatal("log viewing and sharing must be off")
	}
	for _, sc := range kubeScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			d, err := diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
			if err != nil || !d.Matched {
				t.Fatalf("matched=%v err=%v", d.Matched, err)
			}
			t.Logf("workload %s/%s in %s/%s", sc.subject.WorkloadKind, sc.subject.WorkloadName, sc.subject.Cluster, sc.subject.Namespace)
			reportKubernetesDiagnosis(t.Logf, sc.ev.pod, d, func(c investigation.Command) (kubectlCommand, bool) {
				return srv.investigationCommand(sc.subject.Cluster, c)
			})
			r := d.Result
			if err := r.Validate(); err != nil {
				t.Fatalf("result invalid: %v", err)
			}
			if got := firstFamily(d); got != string(sc.family) {
				t.Errorf("first family %s, want %s", got, sc.family)
			}
			var codes []investigation.FindingCode
			for _, f := range r.Findings {
				codes = append(codes, f.Code)
			}
			for _, want := range sc.findings {
				if !slices.Contains(codes, want) {
					t.Errorf("findings %v lack %s", codes, want)
				}
			}
			var text strings.Builder
			for _, a := range r.Recommendations {
				if slices.Contains(sc.forbidden, a.Code) {
					t.Errorf("unsupported recommendation %s: %s", a.Code, a.Summary)
				}
				text.WriteString(a.Summary + "\n")
			}
			for _, f := range r.Findings {
				text.WriteString(f.Summary + "\n")
			}
			for _, bad := range sc.noText {
				if strings.Contains(strings.ToLower(text.String()), strings.ToLower(bad)) {
					t.Errorf("report mentions %q:\n%s", bad, text.String())
				}
			}
		})
	}
	if counter.calls != 0 {
		t.Fatalf("provider calls %d", counter.calls)
	}
}

// Scenario-specific guarantees beyond the shared expectations.
func TestKubernetesScenarioDetails(t *testing.T) {
	byName := map[string]kubeScenario{}
	for _, sc := range kubeScenarios() {
		byName[sc.name] = sc
	}
	diagnose := func(name string) investigation.Result {
		t.Helper()
		sc := byName[name]
		d, err := diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
		if err != nil || !d.Matched {
			t.Fatalf("%s: matched=%v err=%v", name, d.Matched, err)
		}
		return d.Result
	}
	t.Run("trace-lab cause unknown", func(t *testing.T) {
		r := diagnose("trace-lab-1796224596")
		if r.Outcome != investigation.OutcomePartial || !strings.Contains(r.Findings[0].Summary, "4,712") {
			t.Errorf("outcome %s finding %q", r.Outcome, r.Findings[0].Summary)
		}
		if a := recommendation(r, investigation.ActionInspectRunLogs); !a.Command.Previous || a.Command.Container != "trace" {
			t.Errorf("next check %+v", a)
		}
	})
	t.Run("checkout endpoint and timing", func(t *testing.T) {
		r := diagnose("checkout-api")
		a := recommendation(r, investigation.ActionVerifyProbeEndpoint)
		if !strings.Contains(a.Summary, "/this-path-does-not-exist on port http") || !strings.HasPrefix(a.Summary, "If the liveness probe") ||
			!strings.Contains(a.Summary, "received HTTP 404 when the earlier failure was reported") || strings.Contains(a.Summary, "receives HTTP") {
			t.Errorf("endpoint check %q", a.Summary)
		}
		for _, f := range r.Findings {
			if f.Code == investigation.FindingProbeRestart || f.Code == investigation.FindingLivenessFailing {
				t.Errorf("an earlier probe event explained the latest restart: %s", f.Summary)
			}
		}
	})
	t.Run("missing pvc", func(t *testing.T) {
		r := diagnose("missing-pvc-lab")
		if r.Outcome != investigation.OutcomeSupported || !strings.Contains(r.Findings[0].Summary, "lab-data returned not found") {
			t.Errorf("outcome %s findings %+v", r.Outcome, r.Findings)
		}
	})
	t.Run("missing pvc lookup denied", func(t *testing.T) {
		sc := byName["missing-pvc-lab"]
		sc.ev.claims = []aianalysis.EvidenceItem{{Summary: "Referenced persistent volume claim",
			Details: "pod=missing-pvc-lab; claim=lab-data; source_unavailable=access_denied"}}
		d, err := diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
		if err != nil || d.Result.Findings[0].Code != investigation.FindingClaimUnknown {
			t.Fatalf("err %v findings %+v", err, d.Result.Findings)
		}
		if strings.Contains(d.Result.Findings[0].Summary, "returned not found") {
			t.Error("a denied lookup was reported as a missing claim")
		}
	})
}

func recommendation(r investigation.Result, code investigation.ActionCode) investigation.Recommendation {
	for _, a := range r.Recommendations {
		if a.Code == code {
			return a
		}
	}
	return investigation.Recommendation{}
}

// Events of an earlier pod with the same name, or in another namespace, are
// never read; the current pod's diagnosis is unaffected by them.
func TestKubernetesDiagnosisEventIdentity(t *testing.T) {
	sc := kubeScenarios()[0]
	earlier := sc.ev.pod.DeepCopy()
	earlier.UID = "uid-trace-earlier"
	other := sc.ev.pod.DeepCopy()
	other.Namespace = "other"
	sc.ev.events = append(sc.ev.events,
		podEventFor(earlier, "ev-old", "Warning", "Unhealthy", "kubelet", "spec.containers{trace}",
			"Liveness probe failed: HTTP probe failed with statuscode: 500", 3, time.Minute),
		podEventFor(other, "ev-other", "Warning", "Failed", "kubelet", "spec.containers{trace}",
			"Failed to pull image \"python:3.12-slim\": not found", 3, time.Minute))
	d, err := diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range d.Case.Evidence {
		if o.Code == investigation.CodeLivenessFailed || o.Code == investigation.CodeImagePullFailed {
			t.Errorf("foreign event observed: %+v", o)
		}
	}
	t.Run("foreign cluster", func(t *testing.T) {
		c := d.Case
		c.Evidence = slices.Clone(c.Evidence)
		c.Evidence[0].Target.Cluster = "minikube"
		if _, _, err := investigation.DiagnoseKubernetes(c); !errors.Is(err, investigation.ErrForeignCluster) {
			t.Errorf("err %v", err)
		}
	})
}

// No message text, probe header, exec command or Secret content reaches the
// case; only fixed reasons and bounded tokens do.
func TestKubernetesCaseSanitized(t *testing.T) {
	const secret = "s3cr3t-Value-xyz"
	pod := fixturePod("apps", "api-1", "uid-api-1", nil, corev1.Container{Name: "api", Image: "registry.example.com/api:1",
		LivenessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "curl -H 'Authorization: " + secret + "'"}}}},
		ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready?token=" + secret,
			Port: intstr.FromInt32(8080), HTTPHeaders: []corev1.HTTPHeader{{Name: "X-Token", Value: secret}}}}}})
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "api", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
		Reason: "CreateContainerConfigError", Message: `couldn't find key password in Secret apps/db-` + secret}}}}
	ev := evidence(pod, podEventFor(pod, "ev-pull", "Warning", "Failed", "kubelet", "spec.containers{api}",
		"Failed to pull image \"registry.example.com/api:1\": 401 Unauthorized: token "+secret, 2, time.Minute))
	d, err := diagnoseKubernetesPod(standalone("lab", pod), ev, kubeNow)
	if err != nil {
		t.Fatal(err)
	}
	if dump := fmt.Sprintf("%+v", d); strings.Contains(dump, secret) || strings.Contains(dump, "Unauthorized: token") {
		t.Fatalf("message content reached the diagnosis:\n%s", dump)
	}
	for _, o := range d.Case.Evidence {
		if o.Code == investigation.CodeProbeConfigured && o.Detail.Probe.Kind == investigation.ProbeReadiness && o.Detail.Path != "/ready" {
			t.Errorf("probe path %q", o.Detail.Path)
		}
	}
}

// Times after collection (clock skew) become unknown instead of failing the
// case; an oversized pod is bounded and the omission counted.
func TestKubernetesCaseBounds(t *testing.T) {
	sc := kubeScenarios()[0]
	pod := sc.ev.pod.DeepCopy()
	pod.Status.ContainerStatuses[0].LastTerminationState.Terminated.FinishedAt = ago(-time.Hour)
	sc.ev.pod = pod
	d, err := diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
	if err != nil || !d.Matched {
		t.Fatalf("skewed time failed the case: %v", err)
	}
	for i := range 80 {
		sc.ev.events = append(sc.ev.events, podEventFor(pod, fmt.Sprintf("ev-%d", i), "Warning", "Unhealthy", "kubelet",
			"spec.containers{trace}", "Liveness probe failed: HTTP probe failed with statuscode: 500", 1, time.Duration(i)*time.Second))
	}
	d, err = diagnoseKubernetesPod(sc.subject, sc.ev, kubeNow)
	if err != nil || len(d.Case.Evidence) != maxKubernetesObservations || d.Omitted == 0 {
		t.Fatalf("err %v observations %d omitted %d", err, len(d.Case.Evidence), d.Omitted)
	}
	if err := d.Result.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesSignals(t *testing.T) {
	for output, want := range map[string]struct {
		status int
		reason string
	}{
		"HTTP probe failed with statuscode: 404":                                                                   {404, ""},
		`Get "http://10.0.0.1:8080/x": dial tcp 10.0.0.1:8080: connect: connection refused`:                        {0, investigation.ProbeRefused},
		`Get "http://10.0.0.1:8080/x": context deadline exceeded (Client.Timeout exceeded while awaiting headers)`: {0, investigation.ProbeTimeout},
		"command terminated with exit code 1":                                                                      {0, investigation.ProbeOther},
		"HTTP probe failed with statuscode: 40":                                                                    {0, investigation.ProbeOther},
		"HTTP probe failed with statuscode: 5031":                                                                  {0, investigation.ProbeOther},
	} {
		if status, reason := probeOutput(output); status != want.status || reason != want.reason {
			t.Errorf("probeOutput(%q) = %d %q", output, status, reason)
		}
	}
	for message, want := range map[string]string{
		`Failed to pull image "r.io/a:1": failed to resolve reference "r.io/a:1": unexpected status from HEAD request: 401 Unauthorized`:            investigation.PullAuthRejected,
		`Failed to pull image "r.io/a:1": rpc error: code = NotFound desc = failed to resolve reference "r.io/a:1": r.io/a:1: not found`:            investigation.PullNotFound,
		`Failed to pull image "a:1": Error response from daemon: pull access denied for a, repository does not exist or may require 'docker login'`: investigation.PullDenied,
		`Failed to pull image "r.io/a:1": dial tcp: lookup r.io on 10.96.0.10:53: no such host`:                                                     investigation.PullDNS,
		`Failed to pull image "r.io/a:1": dial tcp 10.0.0.9:443: i/o timeout`:                                                                       investigation.PullConnectivity,
		`Failed to pull image "r.io/a:1": tls: failed to verify certificate: x509: certificate signed by unknown authority`:                         investigation.PullTLS,
		`Failed to pull image "a:1": toomanyrequests: You have reached your pull rate limit`:                                                        investigation.PullRateLimited,
		`Failed to pull image "a:1": rpc error: code = Unknown desc = something unexpected`:                                                         investigation.PullOther,
	} {
		if got := pullReason(message); got != want {
			t.Errorf("pullReason(%q) = %s, want %s", message, got, want)
		}
	}
	for image, want := range map[string]string{"nginx:1.27": "docker.io", "library/nginx": "docker.io",
		"registry.example.com/team/api:1": "registry.example.com", "localhost:5000/api": "localhost:5000", "localhost/api": "localhost"} {
		if got := registryHost(image); got != want {
			t.Errorf("registryHost(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestKubernetesSchedulingBlockers(t *testing.T) {
	type b = schedulingBlocker
	for message, want := range map[string][]b{
		"0/3 nodes are available: 1 node(s) had untolerated taint {node-role.kubernetes.io/control-plane: }, 2 Insufficient cpu, 2 Insufficient memory. preemption: 0/3 nodes are available: 1 Preemption is not helpful for scheduling, 2 No preemption victims found for incoming pod.": {
			{reason: investigation.BlockerTaint, key: "node-role.kubernetes.io/control-plane", nodes: 1},
			{reason: investigation.BlockerCPU, nodes: 2}, {reason: investigation.BlockerMemory, nodes: 2}},
		"0/2 nodes are available: 2 node(s) didn't match Pod's node affinity/selector, 2 Insufficient nvidia.com/gpu.": {
			{reason: investigation.BlockerNodeSelection, nodes: 2}, {reason: investigation.BlockerResource, key: "nvidia.com/gpu", nodes: 2}},
		`0/1 nodes are available: persistentvolumeclaim "lab-data" not found. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.`: {
			{reason: investigation.BlockerClaimNotFound, claim: "lab-data"}},
		"0/1 nodes are available: pod has unbound immediate PersistentVolumeClaims. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.": {
			{reason: investigation.BlockerUnboundClaim}},
		"0/4 nodes are available: 1 node(s) were unschedulable, 1 Too many pods, 2 node(s) had volume node affinity conflict.": {
			{reason: investigation.BlockerUnschedulable, nodes: 1}, {reason: investigation.BlockerPods, nodes: 1},
			{reason: investigation.BlockerVolumeTopology, nodes: 2}},
		"0/3 nodes are available: 3 Insufficient cpu, 3 Insufficient cpu.": {{reason: investigation.BlockerCPU, nodes: 3}},
		"0/3 nodes are avail":                  {{reason: investigation.BlockerOther}},
		"0/3 nodes are available: 3 node(s) h": {{reason: investigation.BlockerOther, nodes: 3}},
		"":                                     {{reason: investigation.BlockerOther}},
	} {
		if got := schedulingBlockers(message); !slices.Equal(got, want) {
			t.Errorf("schedulingBlockers(%q) = %+v, want %+v", message, got, want)
		}
	}
}

func TestKubernetesMissingConfiguration(t *testing.T) {
	for message, want := range map[string]investigation.Detail{
		`secret "app-credentials" not found`:                    {Resource: investigation.Ref{Kind: "Secret", Name: "app-credentials"}},
		`configmap "app-settings" not found`:                    {Resource: investigation.Ref{Kind: "ConfigMap", Name: "app-settings"}},
		`couldn't find key LOG_LEVEL in ConfigMap apps/app-cfg`: {Reason: investigation.ConfigKeyMissing, Key: "LOG_LEVEL", Resource: investigation.Ref{Kind: "ConfigMap", Name: "app-cfg"}},
		`couldn't find key password in Secret apps/db`:          {Reason: investigation.ConfigKeyMissing, Key: "password", Resource: investigation.Ref{Kind: "Secret", Name: "db"}},
	} {
		if got, ok := missingConfiguration(message); !ok || got != want {
			t.Errorf("missingConfiguration(%q) = %+v %v", message, got, ok)
		}
	}
	for _, message := range []string{`secret "Bad Name" not found`, "container has runAsNonRoot and image will run as root",
		`secret "app-cred`, ""} {
		if got, ok := missingConfiguration(message); ok {
			t.Errorf("missingConfiguration(%q) = %+v", message, got)
		}
	}
	if got := evictionResource("The node was low on resource: memory. Threshold quantity: 100Mi"); got != "memory" {
		t.Errorf("evictionResource = %q", got)
	}
}

func TestLiveKubernetesSettings(t *testing.T) {
	for _, ok := range []string{"", "none", "termination", "probe", "memory", "image", "scheduling", "configuration"} {
		if err := validFamilyExpectation(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if validFamilyExpectation("token") == nil {
		t.Error("a log rule was accepted as a Kubernetes family")
	}
	if _, err := parseLiveTarget(liveEnv(map[string]string{"OPSCART_TEST_ALLOW_LOGS": ""})); err != nil {
		t.Errorf("the Kubernetes harness required log access: %v", err)
	}
	if _, err := parseLiveTarget(liveEnv(map[string]string{"OPSCART_AI_API_KEY": "x"})); err == nil {
		t.Error("a provider key was accepted")
	}
}

// The same namespace and pod in two clusters render commands that differ
// only in their mapped contexts; an unmapped cluster gets the non-runnable
// placeholder and guidance, never its alias as a context. Rendering reads no
// Kubernetes API.
func TestKubernetesCommandContext(t *testing.T) {
	logs := investigation.Command{Verb: investigation.VerbLogs, Kind: "pod", Name: "api-7c9d8-abcde",
		Namespace: "shop", Container: "app", Previous: true}
	srv := &server{kubectlContexts: map[string]string{"prod-eu": "arn:aws:eks:eu-west-1:000000000000:cluster/prod",
		"lab": "ops's lab"}}
	eu, _ := srv.investigationCommand("prod-eu", logs)
	lab, _ := srv.investigationCommand("lab", logs)
	want := "kubectl logs 'api-7c9d8-abcde' -n 'shop' -c 'app' --previous --context "
	if eu.Text != want+"'arn:aws:eks:eu-west-1:000000000000:cluster/prod'" || eu.Placeholder || eu.Note != "" {
		t.Errorf("prod-eu %+v", eu)
	}
	if lab.Text != want+`'ops'\''s lab'` || lab.Placeholder {
		t.Errorf("lab %+v", lab)
	}
	for _, cluster := range []string{"staging", ""} {
		cmd, ok := srv.investigationCommand(cluster, logs)
		if !ok || !cmd.Placeholder || !strings.HasSuffix(cmd.Text, "--context "+kubectlContextPlaceholder) ||
			strings.Contains(cmd.Text, "'staging'") || !strings.Contains(cmd.Note, "Replace "+kubectlContextPlaceholder) ||
			!strings.Contains(cmd.Note, "current context") {
			t.Errorf("unmapped %q: %+v", cluster, cmd)
		}
	}
	// A cluster mapped to the empty context ("the kubeconfig's current
	// context") cannot be named, so it is unmapped too.
	srv.kubectlContexts["default"] = ""
	if cmd, _ := srv.investigationCommand("default", logs); !cmd.Placeholder {
		t.Errorf("empty context %+v", cmd)
	}
	pvc := investigation.Command{Verb: investigation.VerbDescribe, Kind: "pvc", Namespace: "shop"}
	if cmd, _ := srv.investigationCommand("prod-eu", pvc); !strings.HasPrefix(cmd.Text, "kubectl describe pvc -n 'shop' --context ") {
		t.Errorf("pvc %+v", cmd)
	}
	if _, ok := srv.investigationCommand("prod-eu", investigation.Command{}); ok {
		t.Error("an empty command rendered")
	}
	if _, ok := srv.investigationCommand("prod-eu", investigation.Command{Verb: "exec", Kind: "pod", Name: "x", Namespace: "y"}); ok {
		t.Error("an unknown verb rendered")
	}

	// End to end: identical namespace and pod names in two clusters.
	sc := kubeScenarios()[0]
	var texts []string
	for _, cluster := range []string{"prod-eu", "lab"} {
		subject := sc.subject
		subject.Cluster = cluster
		d, err := diagnoseKubernetesPod(subject, sc.ev, kubeNow)
		if err != nil || !d.Matched {
			t.Fatalf("%s: %v", cluster, err)
		}
		a := recommendation(d.Result, investigation.ActionInspectRunLogs)
		cmd, ok := srv.investigationCommand(a.Target.Cluster, a.Command)
		if !ok || a.Target.Cluster != cluster {
			t.Fatalf("%s: %+v", cluster, a)
		}
		texts = append(texts, cmd.Text)
	}
	if texts[0] == texts[1] || !strings.Contains(texts[0], "cluster/prod'") || !strings.Contains(texts[1], `'ops'\''s lab'`) {
		t.Errorf("commands %q", texts)
	}
}
