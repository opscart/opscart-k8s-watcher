package main

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

// firstInvestigationExcerpt returns the log excerpt item exactly as the fake
// provider received it in the operator's first request.
func firstInvestigationExcerpt(t *testing.T, previous bool, raw string) aianalysis.EvidenceItem {
	t.Helper()
	request := firstInvestigationRequest(t, previous, raw)
	for _, item := range request.Evidence {
		if item.Type == aianalysis.EvidenceLogExcerpt {
			return item
		}
	}
	t.Fatal("provider received no log excerpt")
	return aianalysis.EvidenceItem{}
}

// firstInvestigationRequest runs the operator's first one-click request against
// a pod whose current or previous container log is raw, and returns the complete
// request the fake provider received.
func firstInvestigationRequest(t *testing.T, previous bool, raw string) aianalysis.AnalysisRequest {
	t.Helper()
	scan, db, pod := aiLogSignalsCrashFixture("prod", 0, false, false, 0)
	status := "ProbeFailure"
	if previous {
		status = "CrashLoopBackOff"
		pod.Status.ContainerStatuses[0].RestartCount = 1
		pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
	} else {
		pod.Status.ContainerStatuses[0].Ready = false
	}
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, scan.report.Timestamp)
	scan.wasteAudit.StalePods[0].Status = status
	inc := &db.incidents["prod"][0]
	inc.IssueType = store.CanonicalIssueType(status)
	inc.Fingerprint = store.WorkloadFingerprintForPod(pod.Namespace, pod.Name, inc.IssueType)
	provider := &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}
	srv, _, _ := newAILogSignalsTestServer("prod", scan, db, provider, pod)
	srv.incidentEvidenceEnabled = true
	srv.logTransmission = aianalysis.LogTransmissionExcerpts
	srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, opts *corev1.PodLogOptions) ([]byte, error) {
		if opts.Previous != previous || !opts.Timestamps || *opts.TailLines != investigationLogTailLines || *opts.LimitBytes != investigationLogMaxBytes {
			t.Fatalf("unexpected log options %+v", opts)
		}
		return []byte(raw), nil
	}
	selections := collectWarRoomAISelections(scan, "prod", db)
	if len(selections) != 1 {
		t.Fatalf("active selections: %d", len(selections))
	}
	r := aiFormPost(t, srv.handleWarRoomAIAnalysis, "/api/warroom/ai-analysis?cluster=prod", url.Values{"issue": {selections[0].Selector}}, "http://example.com")
	if r.Code != 200 || provider.calls != 1 {
		t.Fatalf("first investigation HTTP %d: %s", r.Code, r.Body.String())
	}
	return provider.requests[0]
}

// stamped prefixes each line like `kubectl logs --timestamps` does.
func stamped(lines ...string) string {
	var b strings.Builder
	for i, line := range lines {
		b.WriteString("2026-11-30T10:15:0" + string(rune('0'+i%10)) + ".123456789Z " + line + "\n")
	}
	return b.String()
}

// assertDiagnosticOnce checks that a failure's numeric status and symbolic error
// reach the provider, and only once, wherever the source reported them.
func assertDiagnosticOnce(t *testing.T, excerpt, status, symbol string) {
	t.Helper()
	if got, want := strings.Count(excerpt, symbol), 1; got != want {
		t.Errorf("symbol %s appears %d times in %q", symbol, got, excerpt)
	}
	if got, want := strings.Count(excerpt, status), 1; got != want {
		t.Errorf("status %s appears %d times in %q", status, got, excerpt)
	}
}

const (
	springWrapper = "org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'veClient' defined in class path resource [/etc/app/ve.xml]: Invocation of init method failed; nested exception is com.acme.ve.VeException: Failed to initialize LibraryContext"
	springFrame   = "\tat org.springframework.beans.factory.support.AbstractAutowireCapableBeanFactory.initializeBean(AbstractAutowireCapableBeanFactory.java:1786)"
	veFrame       = "\tat com.acme.ve.LibraryContext.init(LibraryContext.java:88)"
	veInline      = "Caused by: com.acme.ve.VeException: Failed to initialize LibraryContext, status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT"
	veBare        = "Caused by: com.acme.ve.VeException: Failed to initialize LibraryContext"
	veNative      = "Status: 571 VE_ERROR_CANNOT_VERIFY_CERT"
	veDiagnostic  = "Caused by: VeException operation=initialize_LibraryContext status_code=571 error=VE_ERROR_CANNOT_VERIFY_CERT"
)

func TestFirstInvestigationKeepsJavaExceptionDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
	}{
		{"inline status", []string{"ERROR 1 --- [main] o.s.boot.SpringApplication : Application run failed", springWrapper, springFrame, veInline, veFrame}},
		{"native status line", []string{springWrapper, springFrame, veBare, veFrame, "\t... 24 common frames omitted", veNative}},
		{"both formats once", []string{springWrapper, springFrame, veInline, veFrame, veNative}},
	} {
		for _, previous := range []bool{false, true} {
			name := tc.name + "/current"
			if previous {
				name = tc.name + "/previous"
			}
			t.Run(name, func(t *testing.T) {
				item := firstInvestigationExcerpt(t, previous, stamped(tc.lines...))
				run := "run=current"
				if previous {
					run = "run=previous"
				}
				header, body, _ := strings.Cut(item.Details, "\n")
				if !strings.Contains(header, run) {
					t.Fatalf("header %q", header)
				}
				assertDiagnosticOnce(t, body, "571", "VE_ERROR_CANNOT_VERIFY_CERT")
				for _, want := range []string{"BeanCreationException", "Caused by: ", "Failed to initialize LibraryContext"} {
					if !strings.Contains(body, want) {
						t.Errorf("excerpt lacks %q: %q", want, body)
					}
				}
			})
		}
	}
}

func TestFirstInvestigationJavaDiagnosticSecondSDKWithSensitiveText(t *testing.T) {
	lines := []string{
		`Exception in thread "main" org.vendor.pay.PaymentBootException: Boot failed password=hunter2`,
		"\tat org.vendor.pay.Boot.main(Boot.java:12)",
		"Caused by: org.vendor.pay.PaymentGatewayException: Unable to create SessionFactory for tenant=acme path=/var/run/secrets/key.pem token=sk-live-abc, status code: 1042; description: PAY_ERR_TOKEN_REJECTED Bearer eyJhbGciOi",
		"\tat org.vendor.pay.Gateway.open(Gateway.java:77)",
		"Status: 1042 PAY_ERR_TOKEN_REJECTED",
		"Caused by: java.io.UncheckedIOException: disk unavailable",
	}
	for _, previous := range []bool{false, true} {
		item := firstInvestigationExcerpt(t, previous, stamped(lines...))
		_, body, _ := strings.Cut(item.Details, "\n")
		assertDiagnosticOnce(t, body, "1042", "PAY_ERR_TOKEN_REJECTED")
		for _, want := range []string{"Unable to create SessionFactory", "tenant=acme", "token=[REDACTED]", "Bearer [REDACTED]", "Boot failed password=[REDACTED]", "UncheckedIOException: disk unavailable"} {
			if !strings.Contains(body, want) {
				t.Errorf("previous=%v excerpt lacks %q: %q", previous, want, body)
			}
		}
		for _, leaked := range []string{"hunter2", "sk-live", "eyJ"} {
			if strings.Contains(item.Details, leaked) {
				t.Errorf("excerpt leaked %q", leaked)
			}
		}
	}
}

func TestJavaDiagnosticAssociation(t *testing.T) {
	const diag = "status_code=571 error=VE_ERROR_CANNOT_VERIFY_CERT"
	nestedWrapper := "org.example.BeanCreationException: nested exception is com.acme.ve.VeException: Failed to initialize LibraryContext, status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT"
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{"separated by an unrelated line is not associated", []string{veBare, veFrame, "INFO retrying", veNative}, "Caused by: VeException\n" + diag},
		{"native line before the exception is not associated", []string{veNative, veBare}, diag + "\nCaused by: VeException"},
		{"conflicting inline pairs are omitted", []string{"Caused by: com.acme.ve.VeException: Failed to initialize LibraryContext, status code: 1; description: ERR_ONE; status code: 2; description: ERR_TWO"}, "Caused by: VeException"},
		{"a different native diagnostic stays separate", []string{veInline, veFrame, "Status: 12 VE_ERROR_OTHER"}, veDiagnostic + "\nstatus_code=12 error=VE_ERROR_OTHER"},
		{"unrelated exception afterward gets nothing", []string{veInline, veFrame, "Caused by: java.io.IOException: x"}, veDiagnostic + "\nCaused by: IOException"},
		{"diagnostic moves from wrapper to the specific cause", []string{nestedWrapper, springFrame, veInline, veNative}, "BeanCreationException\n" + veDiagnostic},
		{"ambiguous operation is omitted", []string{"Caused by: com.acme.ve.VeException: Failed to initialize AlphaContext then failed to load BetaContext, status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT"}, "Caused by: VeException " + diag},
		{"credential-like symbol is rejected", []string{"Caused by: com.acme.ve.VeException: Failed to initialize LibraryContext, status code: 571; description: SK_LIVE_ABC"}, "Caused by: VeException"},
		{"free text after the native line is not a diagnostic", []string{veBare, "Status: 571 VE_ERROR_CANNOT_VERIFY_CERT /etc/ssl/key.pem"}, "Caused by: VeException"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizedLogExcerpt([]byte(stamped(tc.lines...))); got != tc.want {
				t.Errorf("excerpt = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestJavaDiagnosticKeepsRouteTokenEvidenceAndBudget(t *testing.T) {
	route := "operation=load_catalog direction=outbound dependency=mock-catalog method=GET route=/v1/catalog status=404"
	token := "operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: client secret expired"
	got := sanitizedLogExcerpt([]byte(stamped("ERROR "+route, "ERROR "+token, springWrapper, veInline, veFrame, veNative)))
	if want := route + "\n" + token + "\nBeanCreationException\n" + veDiagnostic; got != want {
		t.Errorf("excerpt = %q, want %q", got, want)
	}
	noisy := strings.Repeat("ERROR status=401\nERROR status=503\n", 40) + stamped(veInline, veNative)
	got = sanitizedLogExcerpt([]byte(noisy))
	if len(got) > maxLogExcerptBytes || !strings.HasSuffix(got, veDiagnostic) || strings.Count(got, "VE_ERROR_CANNOT_VERIFY_CERT") != 1 {
		t.Errorf("budgeted excerpt = %q", got)
	}
}

const (
	veWithAllFacts = "Caused by: example.sdk.VeException: Failed to instantiate LibraryContext object, status code: 571; description: VE_ERROR_CANNOT_VERIFY_CERT"
	veWithoutFacts = "Caused by: example.sdk.VeException: Failed to instantiate LibraryContext object"
	nativeHeaderLn = "Caused by: example.sdk.VeExceptionNative: C API error stack: /opt/example/lib/libve.so frame 3"
	nativeFrame    = "\tat example.sdk.VeExceptionNative.<init>(VeExceptionNative.java:23)"
	instantiated   = "Caused by: VeException operation=instantiate_LibraryContext status_code=571 error=VE_ERROR_CANNOT_VERIFY_CERT"
)

// The first request must carry the diagnostic on the exception entry, for the
// shape of the real trace: all three facts on the VeException line itself, then
// a native block, a blank timestamped record and a repeated native status.
func TestFirstInvestigationAttachesVeDiagnosticToException(t *testing.T) {
	wrapper := "org.example.boot.BeanCreationException: Error creating bean with name 'veClient': Invocation of init method failed; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	for _, tc := range []struct {
		name  string
		lines []string
		// wantStatus: the status and symbol are shown, once, on the VeException line.
		// Otherwise the association is ambiguous and the diagnostic is omitted.
		wantStatus bool
	}{
		{"all facts on the exception line, native block repeats them", []string{wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}, true},
		{"exception line only", []string{wrapper, springFrame, veWithAllFacts, veFrame}, true},
		{"native-only status after a blank record", []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}, true},
		{"unrelated record after the native header breaks the association", []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, "INFO retrying connection", veNative}, false},
		{"blank record without a native header does not associate", []string{veWithoutFacts, veFrame, "", veNative}, false},
	} {
		for _, previous := range []bool{false, true} {
			name := tc.name + "/current"
			if previous {
				name = tc.name + "/previous"
			}
			t.Run(name, func(t *testing.T) {
				item := firstInvestigationExcerpt(t, previous, stamped(tc.lines...))
				_, body, _ := strings.Cut(item.Details, "\n")
				if tc.wantStatus {
					assertDiagnosticOnce(t, body, "571", "VE_ERROR_CANNOT_VERIFY_CERT")
				} else if strings.Contains(body, "571") || strings.Contains(body, "VE_ERROR_CANNOT_VERIFY_CERT") {
					t.Errorf("an ambiguous status was attached: %q", body)
				}
				if !strings.Contains(body, "Failed to instantiate LibraryContext") {
					t.Errorf("the failed operation is missing: %q", body)
				}
			})
		}
	}
}

// A second SDK with a different class, operation, status and symbol, through the
// native-block path: nothing in production code names the first SDK's values.
func TestFirstInvestigationNativeBlockSecondSDK(t *testing.T) {
	lines := []string{
		"org.vendor.pay.PaymentBootException: Boot failed",
		"\tat org.vendor.pay.Boot.main(Boot.java:12)",
		"Caused by: org.vendor.pay.PaymentGatewayException: Unable to instantiate SessionFactory for tenant=acme",
		"\tat org.vendor.pay.Gateway.open(Gateway.java:77)",
		"Caused by: org.vendor.pay.GatewayErrorNative: C API error stack /var/lib/vendor/libpay.so",
		"",
		"Status: 1042 PAY_ERR_TOKEN_REJECTED",
	}
	for _, previous := range []bool{false, true} {
		item := firstInvestigationExcerpt(t, previous, stamped(lines...))
		_, body, _ := strings.Cut(item.Details, "\n")
		assertDiagnosticOnce(t, body, "1042", "PAY_ERR_TOKEN_REJECTED")
		if !strings.Contains(body, "PaymentGatewayException: Unable to instantiate SessionFactory for tenant=acme [status_code=1042 error=PAY_ERR_TOKEN_REJECTED]") {
			t.Errorf("previous=%v the status is not on the exception that owns it: %q", previous, body)
		}
	}
}
