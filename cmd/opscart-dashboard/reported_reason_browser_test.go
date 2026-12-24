package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// reasonPods are crashing pods whose logs explain their failure in ways no
// rule of OpsCart knows, hide it, or do not explain it. All synthetic.
func reasonPods() []intelPod {
	crash := func(name string, lines ...string) intelPod {
		pod := fixturePod("apps", name, "uid-"+name, nil, corev1.Container{Name: "app", Image: "registry.example.test/app:1"})
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "CrashLoopBackOff", 6,
			endedRun("Error", 1, 2*time.Minute, 100*time.Second, name+"-6"))}
		return intelPod{cluster: "opscart", issue: "crash_loop", pod: pod, logs: map[string][]byte{"app/previous": localLog(lines...)}}
	}
	const expired = "AADSTS7000222: The provided client secret keys for app '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' are expired. " +
		"Visit https://aka.ms/NewClientSecret to create new keys."
	sidecar := crash("sidecar-lab", "ERROR com.example.PlannerException: schedule W52 has overlapping crews on vessel 9", "\tat com.example.Planner.run(Planner.java:63)")
	sidecar.pod.Spec.Containers = append([]corev1.Container{{Name: "proxy", Image: "registry.example.test/proxy:1"}}, sidecar.pod.Spec.Containers...)
	sidecar.pod.Status.ContainerStatuses = append([]corev1.ContainerStatus{healthy("proxy")}, sidecar.pod.Status.ContainerStatuses...)
	sidecar.logs["proxy/current"] = localLog("ERROR upstream reset, retrying: peer list is empty")
	return []intelPod{
		crash("unknown-lab", "2026-12-21 10:00:00.000 ERROR [main] c.e.Batch : Settlement batch stopped",
			"com.example.settle.WindowGateHeld: settlement window for 2026-12-20 is closed by treasury <img src=x onerror=\"window.__reason=1\">",
			"\tat com.example.settle.Gate.open(Gate.java:118)"),
		crash("expired-lab", "2026-12-21 10:00:00.000 ERROR [w-1] c.m.a.ConfidentialClient : Execution failed.",
			"com.microsoft.aad.msal4j.MsalServiceException: "+expired, "\tat com.microsoft.aad.msal4j.Http.read(Http.java:73)",
			"2026-12-21 10:00:00.100 ERROR [w-1] c.a.i.Credential : getToken() failed for scopes [https://example.azconfig.io/.default]: "+expired),
		crash("nested-lab", "2026-12-21 10:00:00.000 ERROR [main] o.s.b.SpringApplication : Application run failed",
			"org.example.BeanCreationException: Error creating bean with name 'pricing'", "\tat org.example.Factory.create(Factory.java:12)",
			"Caused by: com.example.ClientException: Unable to open catalogue", "\tat com.example.Client.open(Client.java:31)",
			"Caused by: com.example.CatalogueSealedException: catalogue 2026-Q4 is sealed", "  until the audit closes", "\tat com.example.Store.read(Store.java:77)"),
		crash("structured-lab", `{"level":"error","msg":"dispatch refused","err":{"type":"CorridorClosed","message":"corridor NORTH-3 is in blackout until dawn","code":"E4417"}}`),
		crash("withheld-lab", "ERROR com.example.KeyException: password=S3cretValue1", "\tat com.example.Keys.load(Keys.java:9)"),
		crash("silent-lab", "ERROR com.example.PipelineException", "\tat com.example.Pipeline.run(Pipeline.java:40)"),
		crash("competing-lab", "ERROR cannot open gate: tide table is out of date", "INFO retrying", "ERROR cannot close lock: chamber 2 is occupied"),
		sidecar,
	}
}

// TestReportedReasonBrowser drives the reported reason on the Evidence page
// in headless Chrome, with AI disabled and enabled. Opt-in, like the other
// browser checks; OPSCART_SCREENSHOTS=<dir> also writes screenshots.
func TestReportedReasonBrowser(t *testing.T) {
	if os.Getenv("OPSCART_BROWSER_TESTS") == "" {
		t.Skip("set OPSCART_BROWSER_TESTS=1 to run browser interaction checks")
	}
	node, err := exec.LookPath("node")
	chrome := browserBinary()
	if err != nil || chrome == "" {
		t.Skip("node and Chrome are required")
	}
	provider := &invFakeProvider{}
	provider.mode.Store("")
	ps := httptest.NewServer(provider)
	defer ps.Close()
	config, _ := json.Marshal(map[string]any{"provider": ps.URL, "servers": []*intelServer{
		newIntelServerFor(t, "ai-disabled", reasonPods(), true, "", ""),
		newIntelServerFor(t, "ai-enabled", reasonPods(), true, ps.URL, aianalysis.LogTransmissionExcerpts),
	}})
	cmd := exec.Command(node, filepath.Join("testdata", "reported_reason_browser.mjs"), chrome, t.TempDir())
	cmd.Env = append(os.Environ(), "REVIEW_AUTH=review:synthetic", "REASON_FIXTURE="+string(config))
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("browser checks failed: %v", err)
	}
}
