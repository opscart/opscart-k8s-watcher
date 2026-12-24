package logsignal

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// privacyLog plants a distinct synthetic secret in every place a failure
// report can carry one. Every secret contains "SECRET" or is a JWT, so a
// single search finds any that leaks.
func privacyLog() []string {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWIifQ.c2lnbmF0dXJlU0VDUkVU"
	return []string{
		// Exception message and a connection string.
		"2026-12-21 10:00:00.000 ERROR [main] c.e.Db : Failed to open OrdersDatabase with Server=db.example.test;User Id=svc;Password=CONN-SECRET-1;",
		"com.example.db.OrdersDatabaseUnavailableException: login for svc with password=MSG-SECRET-2 rejected by postgres://svc:USERINFO-SECRET-3@db.example.test:5432/orders?sslmode=require&password=QUERY-SECRET-4",
		"\tat com.example.db.Pool.open(Pool.java:12) [token=FRAME-SECRET-5]",
		"Caused by: com.example.db.AuthTokenRejectedException: Authorization: Bearer BEARER-SECRET-6 rejected; client_secret=CLIENT-SECRET-7 api_key=" + jwt,
		"\tat com.example.db.Auth.login(Auth.java:40)",
		// A credential in a URI path, as webhooks and presigned URLs carry one.
		"2026-12-21 10:00:01.000 ERROR [main] c.e.Hooks : Failed to send AlertBatch: https://hooks.example.test/services/T00000000/B11111111/k3Yp9QzR7mW2xV5nL8sT4uJ6 is unavailable",
		"2026-12-21 10:00:02.000 ERROR [main] c.e.Blob : Failed to read archive: https://store.example.test/vault/Z9q8W7e6R5t4Y3u2I1o0/data.bin?sig=SIG-SECRET-8 not found",
		"2026-12-21 10:00:02.500  INFO [main] c.e.Blob : archive scan finished",
		// A Python traceback whose source line carries a credential comment.
		"Traceback (most recent call last):",
		`  File "/srv/app/client.py", line 7, in connect`,
		"    session = login(user, pw)  # api_key=COMMENT-SECRET-9",
		"app.errors.LoginRejectedError: Failed to authenticate PaymentClient: password=TRACE-SECRET-10 is invalid",
		// Nested JSON with a header and an error object.
		`{"level":"error","msg":"Failed to call PaymentApi","error":{"type":"com.example.pay.PayGatewayDeniedException","message":"token NESTED-SECRET-11 denied","stack":"com.example.pay.PayGatewayDeniedException: token NESTED-SECRET-12 denied\n\tat com.example.pay.Client.call(Client.java:9)"},"request":{"headers":{"authorization":"Bearer HEADER-SECRET-13"}},"code":"AKIAIOSFODNN7EXAMPLE"}`,
		// Secrets in places a type, code or operation would be read from.
		"2026-12-21 10:00:03.000 ERROR [main] c.e.Keys : Failed to load k9X2m4P7q1R8s5T3 for tenant",
		`level=error msg="Failed to publish InvoiceEvent" error="broker rejected key BROKER-SECRET-14" code=ERR_BROKER_REJECTED`,
	}
}

// No planted secret, and no credential keyword, reaches an observation, a
// finding, a recommendation or a summary.
func TestFailurePrivacy(t *testing.T) {
	reading := observe(read("app", investigation.RecencyPrevious), privacyLog()...)
	if len(reading.Observations) != 7 {
		t.Fatalf("%d observations: not every planted position was exercised", len(reading.Observations))
	}
	r, matched, err := investigation.DiagnoseApplicationFailure(diagnosisCase(reading.Observations...))
	if err != nil || !matched {
		t.Fatalf("matched %v err %v", matched, err)
	}
	out, _ := json.Marshal(struct {
		R investigation.Result
		O Reading
	}{r, reading})
	text := string(out)
	for _, leak := range []string{"SECRET", "eyJ", "c2lnbmF0dXJl", "AKIA", "k3Yp9QzR7mW2xV5nL8sT4uJ6", "Z9q8W7e6R5t4Y3u2I1o0",
		"T00000000", "k9X2m4P7q1R8s5T3", "sig=", "sslmode", "password", "Password", "Bearer", "client_secret", "api_key",
		"svc:", "@db", "data.bin", "session = login"} {
		if strings.Contains(text, leak) {
			t.Errorf("%q leaked into the result", leak)
		}
	}
	// The reported reasons do not serialize with the result. They keep the
	// name of a masked credential, never its value or a source line.
	stated := 0
	for _, o := range reading.Observations {
		x := o.Detail.Failure.Reported
		if x.State == investigation.ReasonStated {
			stated++
		}
		if x.Text != "" && strings.Contains(text, x.Text) {
			t.Errorf("the reason %q serialized with the result", x.Text)
		}
		for _, leak := range []string{"SECRET", "eyJ", "c2lnbmF0dXJl", "AKIA", "k3Yp9QzR7mW2xV5nL8sT4uJ6", "Z9q8W7e6R5t4Y3u2I1o0",
			"T00000000", "k9X2m4P7q1R8s5T3", "svc:", "session = login"} {
			if strings.Contains(x.Text+"\n"+x.Context, leak) {
				t.Errorf("reason carries %q: %+v", leak, x)
			}
		}
	}
	if stated < 6 {
		t.Errorf("%d reasons stated: too few were exercised", stated)
	}
	// What is kept is useful: types, files, operations, hosts and safe paths.
	for _, kept := range []string{"AuthTokenRejectedException", "Auth.java", "send_AlertBatch", "hooks.example.test",
		"/services/[redacted]/[redacted]/[redacted]", "/vault/[redacted]", "LoginRejectedError", "client.py",
		"PayGatewayDeniedException", "ERR_BROKER_REJECTED", "/vault/[redacted]/[redacted]", `"Operation":"load"`} {
		if !strings.Contains(text, kept) {
			t.Errorf("%q was not kept", kept)
		}
	}
}

// A detail that does not validate is rejected with a fixed reason that
// never repeats the value.
func TestFailureValidationErrorsCarryNoValue(t *testing.T) {
	bad := investigation.Observation{ID: "o1", Code: investigation.CodeApplicationFailure, Source: investigation.SourceContainerLog,
		Strength: investigation.StrengthReported, Support: []string{"log1"},
		Target: investigation.Target{Cluster: "lab-a", Namespace: "apps", PodName: "api-1", Container: "app"},
		Detail: investigation.Detail{Exception: "X", Failure: investigation.FailureDetail{Outer: "password=VALIDATION-SECRET-15 x"}}}
	_, _, err := investigation.DiagnoseApplicationFailure(diagnosisCase(bad))
	if !errors.Is(err, investigation.ErrInvalidInput) || strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "password") {
		t.Fatalf("err %v", err)
	}
}
