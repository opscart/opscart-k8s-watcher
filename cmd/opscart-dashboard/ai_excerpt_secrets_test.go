package main

import (
	"strings"
	"testing"
)

// sentLog is what a provider receives of a whole log.
func sentLog(p externalPolicy, log string) string {
	text := p.failureContext([]byte(log), logFailures{}).Text
	p.protectIdentifiers(text)
	return p.excerpt(text)
}

// The value of a credential is removed from the whole excerpt, whichever
// form it has there and whether it stands before or after its label.
func TestCredentialRepeatedInExcerpt(t *testing.T) {
	places := []string{
		`ERROR cannot open /data/%s/keys`, `ERROR cannot open /x/%s.yaml: permission denied`, `ERROR GET /%s returned status 404`, `ERROR GET /reset/%s returned status 404`,
		`ERROR GET https://api.example.test/%s returned 404`, `ERROR GET https://api.example.test/v1/%s/items returned 404`, `ERROR the page is %s`, `ERROR operation %s failed`,
		`ERROR connection to %s:5432 refused`, `ERROR login failed for user "%s"`, `{"level":"error","msg":"request to /v1/%s failed"}`, `level=error msg="cannot find %s"`,
	}
	labels := []string{
		`ERROR login failed password=%s`, `ERROR login failed, password: "%s"`, `ERROR PGPASSWORD=%s psql -h orders-db failed`, `ERROR redis AUTH %s failed`, `ERROR AUTH app %s failed`,
		`ERROR redis-cli -h 10.1.2.3 -a %s failed`, `ERROR cannot connect to postgres://app:%s@orders-db:5432/orders`, `ERROR cannot connect to redis://:%s@orders-db:6379/0`,
		`ERROR Authorization: Bearer %s rejected`, `ERROR Authorization: token %s rejected`, `ERROR GET https://b.example.test/report?X-Amz-Signature=%s returned 403`, `ERROR GET /report?access_token=%s returned status 403`,
		`{"level":"error","msg":"login failed","password":"%s"}`, `ERROR Host=orders-db;Username=app;Password=%s;Database=orders`, `ERROR X-Api-Key: %s was rejected`, `ERROR mysql -u app -p%s failed`,
	}
	for _, value := range []string{"hidden", "marmot", "marmot-7", "public", "word"} {
		for _, label := range labels {
			for _, place := range places {
				named, repeated := strings.Replace(label, "%s", value, 1), strings.Replace(place, "%s", value, 1)
				for _, log := range []string{named + "\n" + repeated, repeated + "\n" + named} {
					// The words of the label's own line may hold the value by chance.
					if got := sentLog(testPolicy("orders-db"), log); containsWord(got, value) {
						t.Errorf("%s\nsent %s", log, got)
					}
				}
			}
		}
	}
	basic := "ERROR Authorization: Basic YXBwOmhpZGRlbg== rejected\nERROR the page is hidden"
	if got := sentLog(testPolicy(), basic); strings.Contains(got, "hidden") || strings.Contains(got, "YXBw") {
		t.Error(got)
	}
	// The fixture TestExternalExcerptPrivacy had before routes were kept.
	route := "ERROR retry https://user:pass@192.0.2.5:443/hidden?token=seed\nERROR broker.example.test retry https://BROKER.example.test/hidden\nERROR login failed password=hidden"
	if got := sentLog(testPolicy(), route); strings.Contains(got, "hidden") || strings.Contains(got, "seed") || strings.Contains(got, "pass@") {
		t.Error(got)
	}
}

func containsWord(text, word string) bool {
	for _, w := range strings.FieldsFunc(policyLabel.ReplaceAllString(strings.ToLower(text), " "), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) {
		if w == word {
			return true
		}
	}
	return false
}

// What a sentence about a credential goes on with is no value, and a
// diagnosis beside one keeps its words.
func TestRepeatedWordsOfAFailureStay(t *testing.T) {
	const after = "\nERROR authentication failed: token expired, access denied for the user after 500 ms"
	for _, line := range []string{
		`ERROR password authentication failed for user "app"`, `ERROR token: expired`, `ERROR password is required`, `ERROR Access denied (using password: YES)`, `ERROR invalid password: authentication failed`,
		`ERROR redis AUTH failed`, `ERROR secret not found`, `ERROR max_tokens=500 exceeded`, `ERROR password=null`, `ERROR open /certs/password: permission denied`,
	} {
		want := sentLine(testPolicy(), strings.TrimSpace(after))
		if got := sentLog(testPolicy(), line+after); !strings.Contains(got, want) {
			t.Errorf("%s\nsent %s\nwant %s", line, got, want)
		}
	}
	const request = "ERROR operation=acquire_token dependency=identity-provider status=401"
	if got := sentLog(testPolicy(), request); !strings.Contains(got, "dependency=identity-provider") {
		t.Errorf("sent %s", got)
	}
}

// A route is kept without what grants access or whom it concerns.
func TestRoutesHideCredentialsAndPeople(t *testing.T) {
	for route, secret := range map[string]string{
		"/token/hidden": "hidden", "/api/key/marmot/use": "marmot", "/reset-password/marmot": "marmot", "/reset/password/hidden": "hidden", "/session/marmot": "marmot", "/invite/marmot": "marmot",
		"/magic-link/marmot": "marmot", "/customers/jane/orders": "jane", "/accounts/alice": "alice", "/api/v1/users/alice/items": "alice", "/members/grace": "grace", "/hooks/T0/kQ7xN2mP9vL4": "kQ7x",
		"/auth/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc": "eyJ", "/by-email/ann@example.test": "ann", "/files/report?sig=hidden": "hidden", "/files/report?token=marmot&x=1": "marmot",
	} {
		for _, line := range []string{"ERROR GET " + route + " returned status 401", "ERROR GET https://api.example.test" + route + " returned 401", "ERROR GET https://app:pw@api.example.test" + route + " returned 401"} {
			if got := sentLog(testPolicy(), line); containsWord(got, secret) || strings.Contains(got, "pw@") {
				t.Errorf("%s\nsent %s", line, got)
			}
		}
		if got := testPolicy().probe(strings.Split(route, "?")[0]); containsWord(got, secret) && !strings.Contains(route, "?") {
			t.Errorf("probe %s became %s", route, got)
		}
	}
	for _, route := range []string{"/api/token/refresh", "/customers/health", "/api/v1/orders/health", "/session/login", "/accounts/v1/status"} {
		if got := sentLog(testPolicy(), "ERROR GET "+route+" returned status 503"); !strings.Contains(got, route) {
			t.Errorf("%s became %s", route, got)
		}
	}
}

// A credential is masked where it is given, whatever it looks like.
func TestCredentialMaskedWhereItIsGiven(t *testing.T) {
	for _, value := range []string{"7", "ab", "1234", "4821", "28901", "404", "to", "failed", "error", "admin", "login", "hidden"} {
		for _, label := range []string{`ERROR rejected password=%s`, `ERROR rejected password="%s"`, `ERROR rejected, password: "%s"`, `ERROR rejected PGPASSWORD=%s`, `ERROR rejected for postgres://app:%s@orders-db:5432/x`,
			`ERROR rejected Host=orders-db;Username=app;Password=%s`, `ERROR rejected {"password":"%s"}`, `ERROR rejected redis-cli -a %s`, `ERROR rejected AUTH "%s"`} {
			line := strings.Replace(label, "%s", value, 1)
			_, tail, _ := strings.Cut(sentLog(testPolicy("orders-db"), line), "rejected")
			if containsWord(tail, value) {
				t.Errorf("%s\nsent %s", line, tail)
			}
		}
	}
}

// A short number or word given as a credential is masked again where a value
// stands, and the numbers and words a failure is told with stay.
func TestWeakCredentialRepeated(t *testing.T) {
	for _, tc := range []struct{ value, line, want string }{
		{"4821", "ERROR request 4821 failed", "ERROR request [REDACTED] failed"},
		{"482", "ERROR request 482 failed", "ERROR request [REDACTED] failed"},
		{"482", "ERROR GET /reports/482/items returned status 404", "ERROR GET /reports/[REDACTED]/items returned status 404"},
		{"404", "ERROR GET /reports/404 returned status 404", "ERROR GET /reports/[REDACTED] returned status 404"},
		{"5432", "ERROR connection to orders-db:5432 refused", "ERROR connection to orders-db:5432 refused"},
		{"5432", "ERROR connection failed, port 5432", "ERROR connection failed, port 5432"},
		{"137", "ERROR process exited with exit code 137", "ERROR process exited with exit code 137"},
		{"42", "ERROR operation failed at line 42", "ERROR operation failed at line 42"},
		{"28000", "ERROR 1045 (28000): Access denied", "ERROR 1045 (28000): Access denied"},
		{"500", "ERROR request timed out after 500ms", "ERROR request timed out after 500ms"},
		{"10", "ERROR connection is not available (total=10, active=10, idle=0)", "ERROR connection is not available (total=10, active=10, idle=0)"},
		{"failed", "ERROR GET /failed returned status 404", "ERROR GET /[REDACTED] returned status 404"},
		{"failed", "ERROR connection failed", "ERROR connection failed"},
		{"error", "ERROR error in operation", "ERROR error in operation"},
		{"login", "ERROR login failed", "ERROR login failed"},
	} {
		for _, label := range []string{"password=%s", `password="%s"`, "PGPASSWORD=%s"} {
			log := "ERROR rejected " + strings.Replace(label, "%s", tc.value, 1) + "\n" + tc.line
			if got := sentLog(testPolicy("orders-db"), log); !strings.Contains(got, "\n"+tc.want) {
				t.Errorf("%s\nsent %s\nwant %s", log, got, tc.want)
			}
		}
	}
	for _, label := range []string{"pin=4821", "pin is 4821", "OTP: 4821", "password: 4821", "verification code 4821", "redis AUTH 4821"} {
		if got := sentLog(testPolicy(), "ERROR rejected "+label+"\nERROR request 4821 failed"); strings.Contains(got, "4821") {
			t.Errorf("%s: sent %s", label, got)
		}
	}
	// A count beside a similar word is no credential.
	if got := sentLog(testPolicy(), "ERROR rejected, tokens=500\nERROR GET /reports/500 failed"); !strings.Contains(got, "/reports/500") {
		t.Errorf("sent %s", got)
	}
}
