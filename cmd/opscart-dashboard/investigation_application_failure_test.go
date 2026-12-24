package main

import (
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// The enterprise Java acceptance case: a Spring Boot service fails its
// startup probe with HTTP 500 and ends with exit code 137, without
// OOMKilled and without a kubelet Killing event for the run. Its 200-line
// log reports a startup failure whose innermost cause says a messaging
// entity could not be found. All names, hosts and entities are synthetic.

const relayEntity = "'sb://example.servicebus.windows.net/orders/subscriptions/order-consumer'"

// relayStartupLog is the run's log in the production layout: each
// exception type and its message on one line.
func relayStartupLog(rootType, rootMsg string) []string {
	prefix := func(n int, level, logger string) string {
		return fmt.Sprintf("2026-12-20 11:57:%02d.%03d %5s 1 --- [           main] %-40s : ", 10+n/10, n*7%1000, level, logger)
	}
	var out []string
	rec := func(level, logger, msg string) { out = append(out, prefix(len(out), level, logger)+msg) }
	chain := "org.springframework.context.ApplicationContextException: Failed to start bean 'relayFlow'; nested exception is " +
		"org.springframework.beans.factory.BeanInitializationException: Failed to initialize Azure ServiceBus EntityClient; nested exception is " +
		rootType + ": " + rootMsg
	rec("INFO", "c.e.relay.RelayApplication", "Starting RelayApplication v2.0.1 using Java 17.0.9")
	for i := 0; i < 120; i++ {
		rec("INFO", "o.s.i.config.IntegrationRegistrar", fmt.Sprintf("Registering bean definition 'relayHandler%d'", i))
	}
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Adding a subscriber to the error-channel")
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Started bean paymentErrorHandler")
	rec("INFO", "o.s.i.dsl.IntegrationFlowBeanPostProcessor", "Started application integration flow")
	rec("WARN", "s.c.a.AnnotationConfigApplicationContext", "Exception encountered during context initialization - cancelling refresh attempt: "+chain)
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Stopping application context")
	rec("INFO", "o.s.i.endpoint.EventDrivenConsumer", "Removing subscriber from errorChannel")
	rec("WARN", "o.s.s.c.ThreadPoolTaskExecutor", "Timed out waiting for executor to terminate")
	rec("WARN", "i.m.core.instrument.internal.DefaultGauge", "Failed to apply value function for gauge")
	out = append(out, "org.springframework.beans.factory.BeanCreationNotAllowedException: Singleton bean creation not allowed while the factory is in destruction.")
	for i := 0; i < 6; i++ {
		out = append(out, fmt.Sprintf("\tat org.springframework.beans.factory.support.Registry.get%d(Registry.java:%d)", i, 200+i))
	}
	rec("ERROR", "o.s.boot.SpringApplication", "Application run failed")
	out = append(out, chain)
	for i := 0; i < 10; i++ {
		out = append(out, fmt.Sprintf("\tat org.springframework.context.support.Lifecycle.start%d(Lifecycle.java:%d)", i, 170+i))
	}
	out = append(out, "Caused by: org.springframework.beans.factory.BeanInitializationException: Failed to initialize Azure ServiceBus EntityClient")
	for i := 0; i < 10; i++ {
		out = append(out, fmt.Sprintf("\tat com.example.relay.messaging.EntityClientFactory.create%d(EntityClientFactory.java:%d)", i, 60+i))
	}
	out = append(out, "\t... 18 common frames omitted", "Caused by: "+rootType+": "+rootMsg)
	for i := 0; i < 12; i++ {
		out = append(out, fmt.Sprintf("\tat com.example.vendor.client.Management.lookup%d(Management.java:%d)", i, 90+i))
	}
	out = append(out, "\t... 31 common frames omitted")
	for len(out) < 200 {
		rec("INFO", "c.e.relay.ShutdownReporter", fmt.Sprintf("Released resource pool %d", len(out)))
	}
	return out[:200]
}

// relayScenario is the pod and the previous run's log.
func relayScenario(rootType, rootMsg string) combinedScenario {
	pod := fixturePod("payments", "relay-7f9c6d8b5-qx2lp", "uid-relay", nil,
		corev1.Container{Name: "relay", Image: "eclipse-temurin:17-jre", StartupProbe: httpProbe("/actuator/health", intstr.FromInt32(8080), 30)})
	pod.Status.Phase = corev1.PodRunning
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("relay", "CrashLoopBackOff", 6,
		endedRun("Error", 137, 6*time.Minute, time.Minute, "relay-6"))}
	return combinedScenario{name: "relay", subject: deployment("opscart", "payments", "relay"), pod: pod,
		events: []corev1.Event{podEventFor(pod, "ev-startup", "Warning", "Unhealthy", "kubelet", "spec.containers{relay}",
			"Startup probe failed: HTTP probe failed with statuscode: 500", 180, 70*time.Second)},
		read: fixtureRead("relay", "relay-6", investigation.RecencyPrevious, relayStartupLog(rootType, rootMsg)...)}
}

// unseenWorkerScenario is a Node worker whose previous run crashed with an
// exception type, library and service no rule has ever seen.
func unseenWorkerScenario() combinedScenario {
	pod := fixturePod("payments", "ledger-sync-5b7d9c4f6-m3k8t", "uid-ledger-sync", nil,
		corev1.Container{Name: "sync", Image: "node:22-alpine"})
	pod.Status.Phase = corev1.PodRunning
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("sync", "CrashLoopBackOff", 4,
		endedRun("Error", 1, 4*time.Minute, 3*time.Minute, "sync-4"))}
	return combinedScenario{name: "ledger-sync", subject: deployment("opscart", "payments", "ledger-sync"), pod: pod,
		read: fixtureRead("sync", "sync-4", investigation.RecencyPrevious,
			"ledger-sync 1.8.0 resuming from checkpoint",
			"/app/node_modules/@quasar/ledgerkit/lib/cursor.js:141",
			"      throw new LedgerCursorRewoundError(`cursor ${id} rewound past retention`);",
			"      ^",
			"",
			"LedgerCursorRewoundError: Failed to resume LedgerCursor: cursor position is invalid",
			"    at Cursor.resume (/app/node_modules/@quasar/ledgerkit/lib/cursor.js:141:13)",
			"    at async Sync.start (/app/src/sync.js:44:5) {",
			"  code: 'ELEDGER_CURSOR_REWOUND'",
			"}",
			"",
			"Node.js v22.11.0")}
}

func TestEnterpriseJavaStartupFailure(t *testing.T) {
	for _, root := range []struct{ typ, msg, condition, headline string }{
		{"com.microsoft.azure.servicebus.primitives.MessagingEntityNotFoundException",
			"The messaging entity " + relayEntity + " could not be found.", "The application reports that the messaging entity could not be found.",
			"Messaging entity could not be found"},
		// The same log with a type no rule has ever seen.
		{"org.example.relay.transport.ChannelBindingVanishedException",
			"The channel binding " + relayEntity + " does not exist.", "The exception message reports that something it requires could not be found.",
			"Java ChannelBindingVanishedException at Management.java:90"},
	} {
		t.Run(root.typ, func(t *testing.T) {
			s := relayScenario(root.typ, root.msg)
			d, v := combine(t, s, true)
			reportCombined(t.Logf, v)
			if v.Logs.Lines != 200 || v.Logs.Recognized != 2 {
				t.Fatalf("log status %+v", v.Logs)
			}
			r := d.Local.Result
			var app investigation.Finding
			for _, f := range r.Findings {
				if f.Code == investigation.FindingApplicationFailure {
					app = f
				}
			}
			for _, want := range []string{"reported an application startup failure while initializing EntityClient",
				root.typ, "reported inside ApplicationContextException", root.condition,
				"example.servicebus.windows.net/orders/subscriptions/order-consumer", "reported 2 times",
				"at Management.java line 90"} { // the root's own first frame, not the outer exception's
				if !strings.Contains(app.Summary, want) {
					t.Errorf("application finding lacks %q: %s", want, app.Summary)
				}
			}
			codes := findingCodesOf(r)
			for _, want := range []investigation.FindingCode{investigation.FindingSigkill, investigation.FindingStartupFailing,
				investigation.FindingSameRun} {
				if !slices.Contains(codes, want) {
					t.Errorf("finding %s missing from %s", want, codes)
				}
			}
			for _, rel := range d.Local.Relations {
				if rel.Kind == investigation.RelationEstablished {
					t.Errorf("a relation is presented as established: %+v", rel)
				}
			}
			text := combinedText(r)
			for _, claim := range []string{"deleted", "was verified", "is verified", "caused the exit", "caused exit",
				"killed by the startup probe", "probe killed", "memory exhaustion was", "ran out of memory",
				"BeanCreationNotAllowed", "executor", "error-channel", "Recommended fix"} {
				if strings.Contains(text, claim) {
					t.Errorf("result claims %q", claim)
				}
			}
			for _, a := range r.Recommendations {
				if a.Kind == investigation.ActionRemediation {
					t.Errorf("remediation proposed: %s", a.Summary)
				}
			}

			p := newIntelligencePanel(v, "crash_loop", investigationPageData{}, true)
			if p.Headline != root.headline || p.ActionLabel != "Next check" || !strings.HasPrefix(p.Action.Summary, "Compare the ") ||
				p.Verify != "Confirm EntityClient initializes successfully, the startup probe passes and the container keeps running without new restarts." {
				t.Errorf("decision %q / %q %q / %q", p.Headline, p.ActionLabel, p.Action.Summary, p.Verify)
			}
			if !reflect.DeepEqual(p.Impact, []string{"Exit code 137 without OOMKilled", "Startup probe HTTP 500", "CrashLoopBackOff", "6 restarts"}) {
				t.Errorf("impact %q", p.Impact)
			}
			panel := panelText(renderPanel(t, p))
			for _, want := range []string{"200 lines examined, 2 signals recognized · 1 log finding", "Possible relationship",
				"Not established: whether this failure caused the restarts or the startup probe failure."} {
				if !strings.Contains(panel, want) {
					t.Errorf("panel lacks %q:\n%s", want, panel)
				}
			}
		})
	}
}

// secretLog plants a synthetic secret in every place an application failure
// report can carry one. Each contains "PLANTED" or is a JWT.
func secretLog() []byte {
	return []byte(stamped(
		"2026-12-21 10:00:00.000 ERROR [main] c.e.Db : Failed to open OrdersDatabase with Server=db.example.test;Password=PLANTED-CONN;",
		"com.example.db.OrdersDatabaseUnavailableException: password=PLANTED-MSG rejected by postgres://svc:PLANTED-USERINFO@db.example.test/orders?password=PLANTED-QUERY",
		"\tat com.example.db.Pool.open(Pool.java:12) [token=PLANTED-FRAME]",
		"Caused by: com.example.db.AuthTokenRejectedException: Authorization: Bearer PLANTED-BEARER; client_secret=PLANTED-CLIENT; jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWIifQ.c2lnUExBTlRFRA",
		"\tat com.example.db.Auth.login(Auth.java:40)",
		"2026-12-21 10:00:01.000 ERROR [main] c.e.Hooks : Failed to send AlertBatch: https://hooks.example.test/services/T00000000/k3Yp9QzR7mW2xV5nL8sT4uJ6 is unavailable",
		`{"level":"error","msg":"Failed to call PaymentApi","error":{"type":"com.example.pay.PayGatewayDeniedException","message":"token PLANTED-NESTED denied"},"request":{"headers":{"authorization":"Bearer PLANTED-HEADER"}}}`,
		"Traceback (most recent call last):",
		`  File "/srv/app/client.py", line 7, in connect`,
		"    session = login(user, pw)  # api_key=PLANTED-COMMENT",
		"app.errors.LoginRejectedError: password=PLANTED-TRACE is invalid"))
}

// Planted secrets reach no analysis response, page, server log or stored
// incident data, while the raw log viewer, the authorized place for log
// content, still shows the log as before.
func TestApplicationFailureSecretsNeverLeave(t *testing.T) {
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	h.srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: secretLog()}, func(bool) { h.reads++ })
	var outputs []string
	for _, accept := range []string{"", "text/html"} {
		w := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, accept)
		if w.Code != http.StatusOK {
			t.Fatalf("analysis %d %s", w.Code, w.Body.String())
		}
		outputs = append(outputs, w.Body.String())
	}
	if !strings.Contains(outputs[1], "4 signals recognized") || !strings.Contains(outputs[1], "LoginRejectedError at client.py line 7") ||
		!strings.Contains(outputs[1], "AuthTokenRejectedException") {
		t.Fatalf("the failures were not analyzed, so nothing was checked:\n%s", outputs[1])
	}
	outputs = append(outputs, h.page(t, store.IssueCrashLoop), h.logged.String())
	if !strings.Contains(decodeViewer(t, h.viewer("current", executionToken(traceLabUID, traceLatestRun))).Logs, "PLANTED-MSG") {
		t.Fatal("the authorized raw log viewer no longer shows the log")
	}
	for _, suffix := range []string{"", "-wal"} {
		if data, err := os.ReadFile(h.dbPath + suffix); err == nil {
			outputs = append(outputs, string(data))
		}
	}
	for i, out := range outputs {
		for _, leak := range []string{"PLANTED", "eyJhbGci", "k3Yp9QzR7mW2xV5nL8sT4uJ6", "T00000000", "svc:", "session = login"} {
			if strings.Contains(out, leak) {
				t.Errorf("output %d carries %q", i, leak)
			}
		}
		// The analysis response alone may quote a sanitized reason, which
		// keeps the name of a masked credential. The page, the server log and
		// the incident database hold no message at all.
		labels := []string{"Bearer", "client_secret", "password=", "Password=", "api_key"}
		if i < 2 {
			for _, label := range labels {
				for _, after := range strings.Split(out, label)[1:] {
					if after = strings.TrimLeft(after, " ="); !strings.HasPrefix(after, "[REDACTED]") && !strings.HasPrefix(after, "[WITHHELD]") {
						t.Errorf("output %d shows %q without masking its value", i, label)
					}
				}
			}
			continue
		}
		for _, text := range append(labels, "[REDACTED]", "[WITHHELD]", "is invalid", "is unavailable", "rejected by") {
			if strings.Contains(out, text) {
				t.Errorf("output %d carries message text %q", i, text)
			}
		}
	}
	if !strings.Contains(outputs[1], "OpsCart withheld it because it could not be shown safely") {
		t.Error("the operator is not told that the reason was withheld")
	}
}

// The finding title says what kind of report it is, and never presents a
// simulated failure as a real one.
func TestFailureTitle(t *testing.T) {
	for _, tc := range []struct {
		d    investigation.Detail
		want string
	}{
		{investigation.Detail{Exception: "a.b.QueueGoneException", Failure: investigation.FailureDetail{Phase: investigation.PhaseStartup}},
			"Application startup failed: QueueGoneException"},
		{investigation.Detail{Exception: "a.b.QueueGoneException", Failure: investigation.FailureDetail{Phase: investigation.PhaseStartup,
			Disposition: investigation.DispositionSimulated}}, "Simulated failure reported: QueueGoneException"},
		{investigation.Detail{Exception: "TypeError", Failure: investigation.FailureDetail{Uncaught: true}}, "Unhandled TypeError"},
		{investigation.Detail{Failure: investigation.FailureDetail{Kind: investigation.KindPanic}}, "Application panicked"},
		{investigation.Detail{Exception: "a.PoolInitException"}, "Application reported PoolInitException"},
		{investigation.Detail{Operation: "initialize_connection_pool"}, "Application failed to initialize connection pool"},
		{investigation.Detail{Failure: investigation.FailureDetail{Kind: investigation.KindErrorRecord}}, "Application reported an error"},
	} {
		if got := failureTitle(tc.d); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}
