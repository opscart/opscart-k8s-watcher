package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

var aliasEnd = regexp.MustCompile(`_[A-Z2-7]{16}\]`)

func testPolicy(services ...string) externalPolicy {
	p := externalPolicy{scope: "episode", protected: map[string]string{}, services: map[string]bool{}}
	for _, s := range services {
		p.services[s] = true
	}
	return p
}

// sentLine is one selected log line as a provider receives it.
func sentLine(p externalPolicy, line string) string {
	p.secrets, p.doubtful = findExcerptSecrets([]byte(line)), doubtfulWords([]byte(line))
	r := p.rendering()
	text, _ := logsignal.ExcerptLine(line, r.rules)
	text = logsignal.Disclose(r.identifiers(r.secrets.redact(text)), r.fixed)
	p.protectIdentifiers(text)
	return p.excerpt(text)
}

// Diagnostics of common clients keep their meaning; the names in them do not
// leave. Aliases are shown without their random part.
func TestExcerptKeepsDiagnostics(t *testing.T) {
	for _, tc := range []struct{ name, line, want string }{
		{"postgres login", `psql: error: connection to server at "orders-db" (10.111.43.219), port 5432 failed: FATAL:  password authentication failed for user "devuser"`,
			`psql: error: connection to server at "orders-db" ([IP]), port 5432 failed: FATAL:  password authentication failed for user "[USER]"`},
		{"login that is a plain word", `ERROR password authentication failed for user "app"`, `ERROR password authentication failed for user "[USER]"`},
		{"unverified server", `psql: error: connection to server at "ledger-db" (10.111.43.219), port 5432 failed: Connection refused`,
			`psql: error: connection to server at "[HOST]" ([IP]), port 5432 failed: Connection refused`},
		{"sqlstate", `ERROR relation "orders" does not exist (SQLSTATE 42P01)`, `ERROR relation "orders" does not exist (SQLSTATE 42P01)`},
		{"sqlstate brackets", `ERROR SQLSTATE[28P01] password authentication failed for user "app"`, `ERROR SQLSTATE[28P01] password authentication failed for user "[USER]"`},
		{"npgsql", `Npgsql.PostgresException (0x80004005): 28P01: password authentication failed for user "app"`, `Npgsql.PostgresException (0x80004005): 28P01: password authentication failed for user "[USER]"`},
		{"sql client", `Microsoft.Data.SqlClient.SqlException (0x80131904): Login failed for user 'app'.`, `Microsoft.Data.SqlClient.SqlException (0x80131904): Login failed for user '[USER]'.`},
		{"oracle", `ERROR ORA-01017: invalid username/password; logon denied`, `ERROR ORA-01017: invalid username/password; logon denied`},
		{"mysql", `ERROR 1045 (28000): Access denied for user 'app'@'10.1.2.3' (using password: YES)`, `ERROR 1045 (28000): Access denied for user '[USER]'@'[IP]' (using password: YES)`},
		{"redis", `ERROR redis: dial tcp 10.108.209.224:6379: connect: connection refused`, `ERROR redis: dial tcp [IP]:6379: connect: connection refused`},
		{"redis login", `ERROR WRONGPASS invalid username-password pair or user is disabled.`, `ERROR WRONGPASS invalid username-password pair or user is disabled.`},
		{"redis python", `redis.exceptions.ConnectionError: Error 111 connecting to ledger-cache:6379. Connection refused.`, `redis.exceptions.ConnectionError: Error 111 connecting to [HOST]:6379. Connection refused.`},
		{"jdbc", `org.postgresql.util.PSQLException: Connection to orders-db:5432 refused. Check that the hostname and port are correct.`, `org.postgresql.util.PSQLException: Connection to orders-db:5432 refused. Check that the hostname and port are correct.`},
		{"pool", `ERROR com.zaxxer.hikari.pool.HikariPool: Connection is not available, request timed out after 30000ms (total=10, active=10, idle=0, waiting=7)`,
			`ERROR com.zaxxer.hikari.pool.HikariPool: Connection is not available, request timed out after 30000ms (total=10, active=10, idle=0, waiting=7)`},
		{"own package", `com.acme.internal.LedgerException: ledger is closed`, `LedgerException: ledger is closed`},
		{"status after a credential word", `ERROR token endpoint returned 401`, `ERROR token endpoint returned 401`},
		{"probe", `ERROR readiness probe failed: GET /this-path-does-not-exist returned status 404`, `ERROR readiness probe failed: GET /this-path-does-not-exist returned status 404`},
		{"environment", `ERROR KAFKA_BROKERS is not set`, `ERROR KAFKA_BROKERS is not set`},
		{"tenant sentence", `ERROR tenant not found`, `ERROR tenant not found`},
		{"secret sentence", `ERROR secret not found`, `ERROR secret not found`},
		{"server sentence", `ERROR server: connection refused`, `ERROR server: connection refused`},
		{"cluster sentence", `ERROR cluster unreachable`, `ERROR cluster unreachable`},
		{"user sentence", `ERROR user is not authorized to read table`, `ERROR user is not authorized to read table`},
		{"row key", `ERROR duplicate key orders:42 in batch`, `ERROR duplicate key orders:42 in batch`},
		{"config file", `ERROR cannot read /etc/application/config.yaml: no such file or directory`, `ERROR cannot read /etc/application/config.yaml: no such file or directory`},
		{"certificate", `ERROR cannot load /certs/tls.crt: certificate has expired`, `ERROR cannot load /certs/tls.crt: certificate has expired`},
		{"service account", `ERROR open /var/run/secrets/kubernetes.io/serviceaccount/token: permission denied`, `ERROR open /var/run/secrets/kubernetes.io/serviceaccount/token: permission denied`},
		{"home directory", `ERROR cannot open /home/alice/app/config.yaml: permission denied`, `ERROR cannot open /home/[USER]/app/config.yaml: permission denied`},
		{"mounted share", `ERROR cannot open /mnt/acme-corp/data: permission denied`, `ERROR cannot open /mnt/[PATH]/data: permission denied`},
		{"numbered route", `ERROR GET /api/v1/orders/8812 returned status 500`, `ERROR GET /api/v1/orders/[ID] returned status 500`},
		{"url", `ERROR GET https://api.example.test:8443/api/v1/health returned 503`, `ERROR GET https://[HOST]:8443/api/v1/health returned 503`},
		{"url with a person and a token", `ERROR GET https://api.example.test/users/alice/items?token=abc123 returned 401`, `ERROR GET https://[HOST]/users/[USER]/items returned 401`},
		{"credential in a url", `ERROR cannot connect to postgres://app:hunter2secret@orders-db:5432/orders?sslmode=disable`, `ERROR cannot connect to postgres://orders-db:5432/orders`},
		{"connection string", `ERROR Host=orders-db;Port=5432;Username=app;Password=hunter2;Database=orders`, `ERROR Host=orders-db;Port=5432;Username=[USER];Password=[REDACTED]`},
		{"bracketed ipv6", `ERROR dial tcp [2001:db8::1]:443: i/o timeout`, `ERROR dial tcp [IP]:443: i/o timeout`},
		{"addresses in a row", `ERROR cannot reach 172.15.0.1, 172.16.0.1, 172.31.255.255, 172.32.0.1`, `ERROR cannot reach [IP], [IP], [IP], [IP]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := aliasEnd.ReplaceAllString(sentLine(testPolicy("orders-db"), tc.line), "]")
			if got != tc.want {
				t.Errorf("sent %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The lines of the laboratory scenarios. Selecting S4's line from a log is
// not covered here.
func TestExcerptLaboratoryScenarios(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{`GET /this-path-does-not-exist`, `GET /this-path-does-not-exist`},
		{`ERROR GET /this-path-does-not-exist HTTP 404`, `ERROR GET /this-path-does-not-exist HTTP 404`},
		{`HTTP 404`, `HTTP 404`},
		{`Liveness probe failure`, `Liveness probe failure`},
		{`Liveness probe failed: HTTP probe failed with statuscode: 404`, `Liveness probe failed: HTTP probe failed with statuscode: 404`},
		{`connect ECONNREFUSED 10.108.209.224:6379`, `connect ECONNREFUSED [IP]:6379`},
		{`psql: error: connection to server "orders-db" (10.111.43.219), port 5432 failed: FATAL: password authentication failed for user "app"`,
			`psql: error: connection to server "orders-db" ([IP]), port 5432 failed: FATAL: password authentication failed for user "[USER]"`},
		{`Failed to load signing certificate: /certs/tls.crt not found`, `Failed to load signing certificate: /certs/tls.crt not found`},
	} {
		if got := aliasEnd.ReplaceAllString(sentLine(testPolicy("orders-db"), tc.line), "]"); got != tc.want {
			t.Errorf("sent %q\nwant %q", got, tc.want)
		}
	}
}

// A recognized form gives no cover to what stands beside it, and a log that
// prints one of its own gains nothing.
func TestExcerptFormsHideNoValue(t *testing.T) {
	for _, line := range []string{
		`ERROR password=marmot SQLSTATE 28P01`, `ERROR password: 28P01 marmot`, `ERROR login failed for user "app" with password marmot`,
		`ERROR the password (using password: YES) is marmot`, `ERROR open /var/run/secrets/kubernetes.io/serviceaccount/token: marmot`,
		`ERROR status 401 token marmot9x7Qk2`, `psql: marmot`, `ERROR postgres://app:marmot@orders-db:5432/orders`, `ERROR Host=orders-db;Username=app;Password=marmot`,
		`ERROR refused [ID_MARMOT7MARMOT5MA]`, "ERROR password=\u2800 marmot", "ERROR refused \u2801marmot", `ERROR redis://:marmot@orders-db:6379/0 refused`,
		`{"level":"error","msg":"password authentication failed for user \"app\"","error":"password=marmot \u2800"}`,
	} {
		if got := sentLine(testPolicy("orders-db"), line); strings.Contains(strings.ToLower(got), "marmot") || strings.Contains(got, `"app"`) {
			t.Errorf("%s\nsent %s", line, got)
		}
	}
}

// Only a Service of the issue's own namespace, as the same scan saw it, is
// recognized, and only by its exact name in a host's place.
func TestExcerptServiceNames(t *testing.T) {
	const line = `ERROR connection to orders-db:5432 refused`
	services := []*corev1.Service{}
	for _, name := range [][2]string{{"payments", "orders-db"}, {"other", "ledger-db"}, {"payments", "customer-jane"}} {
		s := &corev1.Service{}
		s.Namespace, s.Name = name[0], name[1]
		services = append(services, s)
	}
	names := serviceNamesByNamespace(services)
	srv := &server{aiRuntime: newWarRoomAIRuntime("p", "m")}
	in := func(ns string) externalPolicy { return srv.investigationPolicy(warRoomAICapture{Services: names[ns]}) }
	for _, tc := range []struct {
		ns, line, want string
	}{
		{"payments", line, "ERROR connection to orders-db:5432 refused"},
		{"other", line, "ERROR connection to [HOST]:5432 refused"},
		{"", line, "ERROR connection to [HOST]:5432 refused"},
		{"payments", `ERROR connection to ledger-db:5432 refused`, "ERROR connection to [HOST]:5432 refused"},
		{"payments", `ERROR connection to orders-db.other:5432 refused`, "ERROR connection to [HOST]:5432 refused"},
		{"payments", `ERROR connection to customer-jane:5432 refused`, "ERROR connection to [HOST]:5432 refused"},
	} {
		if got := aliasEnd.ReplaceAllString(sentLine(in(tc.ns), tc.line), "]"); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.ns, got, tc.want)
		}
	}
	// A secret of the same name keeps its own protection.
	p := in("payments")
	p.protect("orders-db", "SECRET")
	if got := sentLine(p, line); strings.Contains(got, "orders-db") {
		t.Error(got)
	}
}

func TestExternalComponentNames(t *testing.T) {
	p := testPolicy()
	for _, name := range []string{"user-service", "customer-api", "account-service", "token-service", "api-key-rotator", "password-reset", "principal-api",
		"secret-operator", "orders-20261229-job", "orders-29384756", "orders-29384756-x2k8p", "user-service-7f9c6d5b4-x2k8p", "customer-db-0"} {
		if got := p.name(name); got != name {
			t.Errorf("%s became %s", name, got)
		}
	}
	for _, name := range []string{"customer-jane", "customer-jane-api", "tenant-west-api", "user-alice-service", "api-key", "token", "secret-marmot", "orders-12345678", "account-481516-api", "customer-acme-0"} {
		if got := p.name(name); strings.Contains(got, name) {
			t.Errorf("%s was sent", name)
		}
	}
}

func TestExternalProbeRoutes(t *testing.T) {
	for _, route := range []string{"/", "/healthz", "/api/v1/health", "/health/live", "/this-path-does-not-exist", "/orders/health", "/healthz/ready"} {
		c := &corev1.Container{Name: "app", ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: route + "?token=marmot", Port: intstr.FromInt(8080)}}}}
		if got := targetConfiguration(c, &corev1.Pod{}); !strings.Contains(got, "readiness_path="+route+";") || strings.Contains(got, "marmot") {
			t.Errorf("collected %s", got)
		}
		if got := testPolicy().probe(route); got != route {
			t.Errorf("%s became %s", route, got)
		}
	}
	for route, secret := range map[string]string{"/health/kQ7xN2mP9vL4": "kQ7xN2mP9vL4", "/tenant-west/health": "tenant-west", "/api.example.test/health": "example", "/users/alice": "alice"} {
		if got := testPolicy().probe(route); strings.Contains(got, secret) {
			t.Errorf("%s became %s", route, got)
		}
	}
}

// An opaque identifier's alias survives the last check, so the lines that
// repeat it stay related.
func TestExcerptIdentifierAlias(t *testing.T) {
	h := newEvidenceHarness(t, stamped("ERROR job 4815162342108 failed", "ERROR retry of 4815162342108 failed"))
	body, _ := json.Marshal(previewDetails(h.preview(t).Items))
	ids := regexp.MustCompile(`\[ID_[A-Z2-7]{16}\]`).FindAllString(string(body), -1)
	if len(ids) != 2 || ids[0] != ids[1] || strings.Contains(string(body), "4815162342108") {
		t.Errorf("%s", fmt.Sprint(string(body)))
	}
}
