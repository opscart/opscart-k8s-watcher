package main

import (
	"strings"
	"testing"
)

// sentLog is what a provider receives of a whole log.
func sentLog(p externalPolicy, log string) string {
	text := p.failureContext([]byte(log)).Text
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
