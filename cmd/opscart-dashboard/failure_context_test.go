package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestFailureContextKeepsTheFailureAndRedactsCredentials(t *testing.T) {
	for _, tc := range []struct {
		name    string
		lines   []string
		present []string
		absent  []string
	}{
		{"java sender failure", []string{
			"ERROR o.example.app.Dispatcher : Notification dispatch failed",
			"org.example.messaging.DispatchException: Unable to send notification through NotificationSender.dispatch to destination 'queue-placeholder-7f3a' password=FAKE-PW-0001",
			"\tat org.example.messaging.NotificationSender.dispatch(NotificationSender.java:58)",
			"\tat org.example.app.Dispatcher.run(Dispatcher.java:21)",
			"\tat org.example.app.Dispatcher.run(Dispatcher.java:21)",
			"Caused by: org.example.broker.DestinationNotFoundException: Destination 'queue-placeholder-7f3a' does not exist on broker.example.test:5672 (Authorization: Bearer FAKE.TOKEN.0002)",
			"\tat org.example.broker.Client.resolve(Client.java:210)",
			"Caused by: org.example.broker.DestinationNotFoundException: Destination 'queue-placeholder-7f3a' does not exist on broker.example.test:5672 (Authorization: Bearer FAKE.TOKEN.0002)",
		}, []string{
			"NotificationSender.dispatch to destination 'queue-placeholder-7f3a' password=[REDACTED]",
			"at org.example.messaging.NotificationSender.dispatch(NotificationSender.java:58)",
			"does not exist on broker.example.test:5672 (Authorization: Bearer [REDACTED])",
			"at org.example.broker.Client.resolve(Client.java:210)",
		}, []string{"FAKE-PW-0001", "FAKE.TOKEN.0002", "Dispatcher.java"}},
		{"python type error", []string{
			"Traceback (most recent call last):",
			`  File "/srv/app/worker.py", line 31, in handle`,
			"    total = base_price + quantity",
			"            ~~~~~~~~~~~^~~~~~~~~~",
			"TypeError: unsupported operand type(s) for +: 'float' and 'str' (api_key=FAKE-KEY-0005)",
		}, []string{
			`File "worker.py", line 31, in handle`,
			"TypeError: unsupported operand type(s) for +: 'float' and 'str' (api_key=[REDACTED])",
		}, []string{"FAKE-KEY-0005", "/srv/app", "base_price", "~~~"}},
		{"connection string and signed url", []string{
			"ERROR sync failed",
			"example.db.ConnectException: cannot open amqp://svcuser:FAKE-PASS-0004@broker.example.test:5672/vh and https://files.example.test/o?X-Signature=FAKESIG0003&name=report.csv",
		}, []string{"amqp://[REDACTED]@broker.example.test:5672/vh", "?X-Signature=[REDACTED]&name=report.csv"}, []string{"FAKE-PASS-0004", "FAKESIG0003", "svcuser"}},
		{"worker outcome after the failure", []string{
			"Traceback (most recent call last):",
			`  File "/srv/app/worker.py", line 9, in run`,
			"    job.start()",
			"RuntimeError: queue is closed",
			"[ERROR] Worker (pid:23) exited with code 3",
		}, []string{"RuntimeError: queue is closed", "Worker (pid:23) exited with code 3"}, nil},
		{"dumped argument list", []string{
			"Traceback (most recent call last):",
			`  File "/srv/app/worker.py", line 9, in run`,
			"RuntimeError: command failed args: ['orders', 'FAKE-PASS-0006']",
		}, []string{"RuntimeError: command failed args: [arguments omitted]"}, []string{"FAKE-PASS-0006"}},
		{"private key beside the failing sentence", []string{
			"ERROR Failed to load signing key -----BEGIN PRIVATE KEY-----",
			"MIIFAKEKEYMATERIAL",
			"-----END PRIVATE KEY-----",
			"ERROR service stopped",
		}, []string{"Failed to load signing key [private key withheld]", "service stopped", "[withheld: private_key]"}, []string{"MIIFAKEKEYMATERIAL"}},
		{"credential with unknown extent", []string{
			`ERROR login failed: password="FAKE unterminated phrase and more words`,
		}, []string{"login failed: password=[WITHHELD]", "[withheld: credential_boundary_unclear]"}, []string{"FAKE unterminated", "more words"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := failureContextExcerpt([]byte(stamped(tc.lines...)), logFailures{})
			for _, want := range tc.present {
				if !strings.Contains(got.Text, want) {
					t.Errorf("excerpt lacks %q:\n%s", want, got.Text)
				}
			}
			for _, leaked := range tc.absent {
				if strings.Contains(got.Text, leaked) {
					t.Errorf("excerpt contains %q:\n%s", leaked, got.Text)
				}
			}
		})
	}
}

// Trimming drops repeated frames, duplicate causes and chatter first, never cuts the
// innermost cause without saying so, and always marks what it removed.
func TestFailureContextTruncationIsExplicit(t *testing.T) {
	var lines []string
	for i := 0; i < 4; i++ {
		lines = append(lines,
			fmt.Sprintf("example.job.Stage%dException: stage %d failed while %s", i, i, strings.Repeat("loading shard data ", 12)),
			fmt.Sprintf("\tat example.job.Stage%d.run(Stage%d.java:%d)", i, i, 10+i),
			fmt.Sprintf("Caused by: example.io.Shard%dException: shard %d unreadable because %s", i, i, strings.Repeat("the replica rejected the read ", 7)),
			fmt.Sprintf("\tat example.io.Shard%d.read(Shard%d.java:%d)", i, i, 40+i),
			fmt.Sprintf("Caused by: example.io.Replica%dException: replica %d is offline", i, i),
			fmt.Sprintf("\tat example.io.Replica%d.connect(Replica%d.java:%d)", i, i, 70+i),
			fmt.Sprintf("ERROR unrelated chatter %d", i),
		)
	}
	got := failureContextExcerpt([]byte(stamped(lines...)), logFailures{})
	if len(got.Text) > maxFailureContextBytes+len("[truncated: 99 lines omitted]")+1 {
		t.Errorf("excerpt is %d bytes", len(got.Text))
	}
	if !got.Truncated || !strings.Contains(got.Text, "[truncated: ") {
		t.Errorf("truncation was not marked:\n%s", got.Text)
	}
	// The latest block's innermost cause survives the trimming.
	if !strings.Contains(got.Text, "replica 3 is offline") || !strings.Contains(got.Text, "Replica3.connect(Replica3.java:73)") {
		t.Errorf("innermost cause was lost:\n%s", got.Text)
	}

	long := failureContextExcerpt([]byte(stamped("ERROR "+strings.Repeat("diagnostic words ", 60))), logFailures{})
	if !strings.Contains(long.Text, "…[line truncated]") || !long.Truncated {
		t.Errorf("an over-long line was cut silently: %q", long.Text)
	}
}

func TestFailureContextKeepsStructuredRequestFailures(t *testing.T) {
	got := failureContextExcerpt([]byte(stamped("ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired")), logFailures{})
	if want := "operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired"; got.Text != want {
		t.Errorf("excerpt = %q, want %q", got.Text, want)
	}
	if got := failureContextExcerpt([]byte(stamped("ERROR operation=acquire_token dependency=mock-identity status=401 token=FAKE-TOKEN-1")), logFailures{}); strings.Contains(got.Text, "FAKE-TOKEN-1") {
		t.Errorf("credential survived: %q", got.Text)
	}
}
