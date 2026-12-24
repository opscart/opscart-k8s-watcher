package logsignal

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// sensitiveMessages plant one synthetic sensitive value each. secret is a
// part of it that must not survive; keep is what the operator still needs.
// shared marks the values the shared redactor removes on its own, which is
// what an AI excerpt passes through.
var sensitiveMessages = []struct {
	name, message, secret, keep string
	shared                      bool
}{
	{"password assignment", "login failed Password=S3cretValue1;", "S3cret", "login failed", true},
	{"password in prose", "login failed with password S3cretValue1 for user svc", "S3cret", "login failed", true},
	{"argument array", "auth failed command: { args: [ 'orders', 'S3cretValue1' ] }", "S3cret", "auth failed", false},
	{"argument list", "Command '['pg_dump', '-W', 'S3cretValue1']' returned non-zero exit status 2", "S3cret", "exit status 2", false},
	{"user information", "cannot reach postgres://svc:S3cretValue1@db.example.internal/x", "S3cret", "db.example.internal", true},
	{"slash in user information", "cannot reach postgres://svc:S3cret/Value1@db.example.internal/x", "Value1", "db.example.internal", true},
	{"at sign in user information", "cannot reach amqp://svc:S3cret@Value1@mq.example.internal/x", "Value1", "mq.example.internal", true},
	{"bearer", "rejected Authorization: Bearer S3cretValue1abcdef", "S3cret", "rejected", true},
	{"basic", "rejected Authorization: Basic UzNjcmV0VmFsdWUx", "UzNj", "rejected", true},
	{"storage key", "storage refused AccountKey=S3cretValue1abcdefghijklmnop==", "S3cret", "storage refused", true},
	{"connection string", "Cannot open database: Server=tcp:db.example.internal,1433;User ID=svc;Password=S3cret;Value1", "Password=S3", "Cannot open database", true},
	{"shared access signature", "GET https://x.blob.example.test/a?sv=1&sig=S3cretValue1 failed", "S3cret", "x.blob.example.test", true},
	{"access token parameter", "callback https://app.example.test/cb#access_token=S3cretValue1 refused", "S3cret", "app.example.test", false},
	{"refresh token", "exchange failed refresh_token=S3cretValue1 rejected by peer", "S3cret", "exchange failed", true},
	{"escaped JSON", `body {\"password\":\"S3cretValue1\"} was rejected by partner`, "S3cret", "rejected by partner", true},
	{"twice escaped JSON", `body {\\\"client_secret\\\":\\\"S3cretValue1\\\"} was rejected by partner`, "S3cret", "was rejected by partner", true},
	{"nested JSON", `partner refused {"auth":{"client_secret":"S3cretValue1"},"id":7} for quota`, "S3cret", "for quota", true},
	{"short option", "exec failed: mysql -pS3cretValue1 -h db", "S3cret", "exec failed", true},
	{"long option", "exec failed: tool --password S3cretValue1 --quiet", "S3cret", "exec failed", true},
	{"long option with equals", "exec failed: tool --api-key=S3cretValue1 --quiet", "S3cret", "exec failed", true},
	{"cloud key id", "key AKIAIOSFODNN7EXAMPLE is not active", "AKIA", "is not active", true},
	{"hexadecimal key", "api rejected key 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", "9f86d081", "api rejected", true},
	{"signed token", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJsYWIifQ.c2lnbmF0dXJl was refused by issuer", "eyJ", "refused by issuer", true},
	{"symbols in password", "bind refused for svc password=p@ss/w0rd#S3cret!", "S3cret", "bind refused", true},
	{"email", "user jane.doe@example.com is locked by policy", "jane.doe", "is locked by policy", true},
	{"card number", "card 4000 0012 3456 7899 was declined by the bank", "0012", "declined by the bank", true},
	{"password after is", "vault stays sealed: the password is correcthorse for user bob", "correcthorse", "vault stays sealed", true},
	{"quoted passphrase", "password 'correct horse battery' was rejected by ldap", "horse", "was rejected by ldap", true},
	{"spaced key name", "invalid api key: 1234-abcd-5678-efgh supplied by partner", "abcd", "invalid api key", true},
	{"quoted key", "apiKey \"zXy9-qqqq-1111\" not permitted for tenant", "qqqq", "not permitted for tenant", true},
	{"user option", "command curl -u admin:Hunter2x https://a.example.test failed", "Hunter2x", "command curl", true},
	{"long user option", "curl --user admin:Hunter2x https://a.example.test failed", "Hunter2x", "curl --user", true},
	{"password option", "redis-cli -a Hunter2x ping returned an error from server", "Hunter2x", "redis-cli", true},
	{"cookie", "gateway refused Set-Cookie session=abc123def456 as malformed", "abc123", "gateway refused", true},
	{"credential pair", "directory refused credentials (svc, Hunter2x) for binding", "Hunter2x", "directory refused", true},
	{"arrow", "upstream service refused PASSWORD => Hunter2x again", "Hunter2x", "upstream service refused", true},
	{"element", "<db:password>Hunter2x</db:password> rejected by upstream service", "Hunter2x", "rejected by upstream service", true},
	{"slash form", "jdbc:oracle:thin:scott/tiger99@db.example.test:1521/x cannot connect", "tiger99", "cannot connect", true},
	{"personal code", "PIN 4821 rejected by terminal device", "4821", "rejected by terminal device", true},
	{"one-time code", "OTP is 482193 and was rejected by terminal device", "482193", "rejected by terminal device", true},
	{"national id", "ssn 078-05-1120 rejected by verification service", "05-1120", "rejected by verification service", true},
	{"telephone", "phone +1 415 555 0132 rejected by verification service", "555", "rejected by verification service", true},
	{"bank account", "iban DE89370400440532013000 rejected by the bank gateway", "370400", "rejected by the bank gateway", true},
	{"unlabelled argument", "auth failed command: { name: 'AUTH', args: [ 'orders', 'S3cretValue1' ] }", "S3cret", "auth failed", true},
	{"environment dump", "exited: HOME=/root DB_PASS=S3cretValue1 LICENSE_BLOB=S3cretValue2 REGION=eu before ready", "S3cret", "exited", false},
	{"property dump", "request refused { user: 'svc', pin: 'S3cretValue1', mode: 2 } by gateway policy", "S3cret", "by gateway policy", false},
}

func TestReasonRemovesSensitiveValues(t *testing.T) {
	for _, tc := range sensitiveMessages {
		t.Run(tc.name, func(t *testing.T) {
			text, _, changed, ok := NewSanitizer().Reason(tc.message, investigation.MaxReason)
			if strings.Contains(text, tc.secret) {
				t.Fatalf("kept %q in %q", tc.secret, text)
			}
			if !ok || !changed || !strings.Contains(text, tc.keep) {
				t.Errorf("ok %v changed %v: %q lacks %q", ok, changed, text, tc.keep)
			}
			if shared, _ := RedactCredentials(tc.message); tc.shared && strings.Contains(shared, tc.secret) {
				t.Errorf("the shared redactor kept %q in %q", tc.secret, shared)
			}
			// The value is removed wherever the message is cut.
			for limit := 40; limit < len(tc.message)+20; limit += 7 {
				if text, _, _, _ := NewSanitizer().Reason(tc.message, limit); strings.Contains(text, tc.secret) || len(text) > limit {
					t.Fatalf("limit %d: %q", limit, text)
				}
			}
		})
	}
}

// Diagnostic words that only resemble a credential stay readable.
func TestReasonKeepsDiagnosticText(t *testing.T) {
	for _, message := range []string{
		"password authentication failed for user \"orders_app\"",
		"The token has expired and no refresh was possible",
		"duplicate key value violates unique constraint \"orders_pkey\"",
		"container 'pricing-2026' does not exist in storage account exampleprices",
		"dial tcp 10.0.12.7:6379: connect: connection refused",
		"HikariPool-1 - Connection is not available, request timed out after 30000ms (total=10, active=10, idle=0, waiting=47)",
		"ORA-01017: invalid username/password; logon denied",
		"dup key: { sku: 7 }",
		"secret \"registry-pull\" not found in namespace orders",
		"rotate -a daily, keep +3 copies of 2026-12-21 dumps",
		"schema ORDERS2026 requires version 14 at offset 4096",
		"倉庫7は棚卸中のため出庫できません",
	} {
		text, truncated, changed, ok := NewSanitizer().Reason(message, investigation.MaxReason)
		if text != message || truncated || changed || !ok {
			t.Errorf("%q became %q (truncated %v changed %v ok %v)", message, text, truncated, changed, ok)
		}
	}
}

// The same identifier has one label within a request, wherever and in
// whatever case it is written; another request numbers from one again.
func TestIdentifiersWithinOneRequest(t *testing.T) {
	const tenant, app = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	s := NewSanitizer()
	first := s.Identifiers("client '" + app + "' in tenant " + tenant + " was refused; tenant " + strings.ToUpper(tenant))
	if first != "client '[CLIENT_ID_1]' in tenant [TENANT_ID_1] was refused; tenant [TENANT_ID_1]" {
		t.Fatalf("first %q", first)
	}
	if got := s.Identifiers("subscription 11111111-2222-3333-4444-555555555555, owner " + app + ", account arn:aws:iam::123456789012:role/x"); got !=
		"subscription [SUBSCRIPTION_ID_1], owner [CLIENT_ID_1], account arn:aws:iam::[ACCOUNT_ID_1]:role/x" {
		t.Fatalf("second %q", got)
	}
	if got := NewSanitizer().Identifiers("tenant " + app); got != "tenant [TENANT_ID_1]" {
		t.Fatalf("a new request reused a label: %q", got)
	}
	for i := range 3 * maxIdentifiers {
		s.Identifiers("id 11111111-2222-3333-4444-" + strings.Repeat("0", 9) + string([]byte{'0' + byte(i/100), '0' + byte(i/10%10), '0' + byte(i%10)}))
	}
	if len(s.labels) > maxIdentifiers {
		t.Fatalf("%d identifiers kept", len(s.labels))
	}
}

// A key block has no safe remainder, and a message that says nothing once
// its sensitive part is gone is withheld, not reported as missing.
func TestReasonWithheld(t *testing.T) {
	for _, message := range []string{
		"cannot parse -----BEGIN RSA PRIVATE KEY----- MIIEpAIBAAKCAQEA7 -----END RSA PRIVATE KEY----- in store",
		"cannot parse -----BEGIN PRIVATE KEY----- MIIEpAIBAAKCAQEA7",
		"password=S3cretValue1",
		"The password is incorrect for user \"orders_app\"", // nothing tells this from a stated password
		"error: Bearer S3cretValue1abcdef",
	} {
		r := NewSanitizer().reportedReason(message, "", "", reported)
		if r != (investigation.ReportedReason{State: investigation.ReasonWithheld}) {
			t.Errorf("%q: %+v", message, r)
		}
	}
}

func TestReasonBounds(t *testing.T) {
	long := "cannot start ledger: " + strings.Repeat("Schlüssel „währung“ fehlt, ", 400) + "root cause: 倉庫 is closed"
	for limit := 24; limit < 700; limit += 23 {
		text, truncated, _, ok := NewSanitizer().Reason(long, limit)
		if !ok || !truncated || len(text) > limit || !utf8.ValidString(text) {
			t.Fatalf("limit %d: ok %v truncated %v %d bytes %q", limit, ok, truncated, len(text), text)
		}
	}
	text, _, _, _ := NewSanitizer().Reason(long, investigation.MaxReason)
	if !strings.HasPrefix(text, "cannot start ledger: ") || !strings.HasSuffix(text, "root cause: 倉庫 is closed") || !strings.Contains(text, " … ") {
		t.Fatalf("the ends of a long chain were lost: %q", text)
	}
	for message, want := range map[string]string{
		"disk\x00 quota\x1b[31m used\x1b[0m up\r\n\tby tenant":  "disk quota used up by tenant",
		"seat map \u202egnol oot\u202c is \u200blocked":         "seat map gnol oot is locked",
		"shard \xff\xfe is behind the leader":                   "shard \uFFFD is behind the leader",
		"<b>row</b> & \"cell\" 'x' are locked by `job`":         "<b>row</b> & \"cell\" 'x' are locked by `job`",
		"unclosed { user: 'svc', pin: 'S3cretValue1' never end": "unclosed [object omitted]",
	} {
		if text, _, _, _ := NewSanitizer().Reason(message, investigation.MaxReason); text != want {
			t.Errorf("%q became %q, want %q", message, text, want)
		}
	}
}
