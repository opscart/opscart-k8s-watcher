package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// localDiagnosis is the whole answer of the local analysis of a log, with
// its texts one to a line.
func localDiagnosis(t *testing.T, log string, mode aianalysis.DisclosureMode) string {
	t.Helper()
	h := newTraceLabHarness(t, traceTerminated, map[string]string{"opscart": "opscart"})
	h.srv.disclosureMode = mode
	h.srv.podLogReader = kubeletLogReader(map[string][]byte{traceLatestRun: []byte(stampedLog(log))}, func(bool) { h.reads++ })
	body := h.analyze(store.IssueCrashLoop, "current", traceLatestRun, "application/json").Body.Bytes()
	var answer any
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	var texts []string
	var collect func(any)
	collect = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, e := range v {
				collect(e)
			}
		case []any:
			for _, e := range v {
				collect(e)
			}
		case string:
			texts = append(texts, v)
		}
	}
	collect(answer)
	return strings.Join(texts, "\n")
}

// The operator sees what failed by its own name, in either disclosure mode.
func TestLocalDiagnosisKeepsOperationalDetail(t *testing.T) {
	for line, want := range map[string]string{
		`ERROR dial tcp 10.108.209.224:6379: connect: connection refused`:      "10.108.209.224:6379",
		`ERROR dial tcp 203.0.113.9:443: i/o timeout`:                          "203.0.113.9:443",
		`ERROR dial tcp [2001:db8::1]:443: i/o timeout`:                        "[2001:db8::1]:443",
		`ERROR lookup db.internal.example.test on 10.96.0.10:53: no such host`: "db.internal.example.test on 10.96.0.10:53",
		`psql: error: connection to server at "orders-db" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user "devuser"`: `"orders-db" (10.111.43.219), port 5432 failed: FATAL: password authentication failed for user "devuser"`,
		`ERROR password authentication failed for user "orders_ro"`:                                                                                     `for user "orders_ro"`,
		`{"level":"error","msg":"password authentication failed for user \"devuser\" (SQLSTATE 28P01)"}`:                                                `for user "devuser" (SQLSTATE 28P01)`,
		`ERROR 1045 (28000): Access denied for user 'app'@'10.1.2.3' (using password: YES)`:                                                             `1045 (28000): Access denied for user 'app'@'10.1.2.3' (using password: YES)`,
		`ERROR relation "orders" does not exist (SQLSTATE 42P01)`:                                                                                       "(SQLSTATE 42P01)",
		`ERROR could not connect: SQLSTATE[28P01] password authentication failed`:                                                                       "SQLSTATE[28P01] password authentication failed",
		`ERROR SQLSTATE[28000] invalid authorization specification`:                                                                                     "SQLSTATE[28000]",
		`Npgsql.PostgresException (0x80004005): 28P01: password authentication failed for user "devuser"`:                                               `28P01: password authentication failed for user "devuser"`,
		`ERROR ORA-01017: invalid username/password; logon denied`:                                                                                      "ORA-01017: invalid username/password; logon denied",
		`ERROR token endpoint returned 401`:                                                                                                             "token endpoint returned 401",
		`ERROR WRONGPASS invalid username-password pair or user is disabled.`:                                                                           "WRONGPASS invalid username-password pair or user is disabled",
		`ERROR secret orders-db-credentials not found in namespace payments`:                                                                            "secret orders-db-credentials not found in namespace payments",
		`ERROR deployment orders-api in namespace payments has no ready replicas`:                                                                       "deployment orders-api in namespace payments",
		`Failed to load signing certificate: /certs/tls.crt not found`:                                                                                  "/certs/tls.crt not found",
		`ERROR cannot read /etc/application/config.yaml: no such file or directory`:                                                                     "/etc/application/config.yaml",
		`Liveness probe failed: GET /this-path-does-not-exist HTTP 404`:                                                                                 "GET /this-path-does-not-exist HTTP 404",
	} {
		for _, mode := range []aianalysis.DisclosureMode{aianalysis.DisclosureStrict, aianalysis.DisclosureBalanced} {
			if got := localDiagnosis(t, line, mode); !strings.Contains(got, want) {
				t.Errorf("%s: %s\nshows %s", mode, line, got)
			}
		}
	}
}

// Nothing the operator may see by name gives cover to a credential or a
// person.
func TestLocalDiagnosisMasksCredentials(t *testing.T) {
	for _, line := range []string{
		`ERROR redis AUTH sunshine failed`, `ERROR AUTH devuser sunshine failed`, `ERROR command failed: AUTH sunshine`, `ERROR AUTH "sunshine" rejected`, `ERROR redis-cli -h orders-redis -a sunshine failed`,
		`ERROR command 'auth sunshine' was refused`, `{"level":"error","msg":"redis AUTH sunshine failed"}`, `level=error msg="AUTH default sunshine rejected"`, `redis.exceptions.ResponseError: AUTH sunshine failed`,
		`ERROR ["AUTH", "sunshine"] failed`, "ERROR request failed\nERROR redis AUTH sunshine failed", `redis AUTH sunshine: connection refused`,
		`ERROR login failed password=sunshine`, `ERROR password=sunshine SQLSTATE 28P01`, `ERROR password: 28P01 sunshine`, `ERROR PGPASSWORD=sunshine psql failed`, `ERROR cannot connect to postgres://devuser:sunshine@orders-db:5432/orders`,
		`ERROR Host=orders-db;Username=devuser;Password=sunshine`, `ERROR Authorization: Bearer sunshine rejected`, `ERROR X-Api-Key: sunshine rejected`, `ERROR mysql -u app -psunshine failed`,
		`ERROR service password: sunshine rejected`, `ERROR secret sunshine rejected`, `ERROR password authentication failed for user "sunshine"`, `ERROR the token in namespace payments is sunshine`,
		`ERROR (using password: sunshine)`, "ERROR password=\u2800 sunshine",
	} {
		if got := localDiagnosis(t, line, aianalysis.DisclosureStrict); strings.Contains(strings.ToLower(got), "sunshine") {
			t.Errorf("%s\nshows %s", line, got)
		}
	}
}
