package main

import (
	"strings"
	"testing"
)

func TestCodeNames(t *testing.T) {
	for _, tc := range []struct{ name, line, strict, balanced string }{
		{"time", "2026-12-21 10:00:00.123 ERROR connection refused", "10:00:00.123", "10:00:00.123"},
		{"logger", "2026-12-21 10:00:00.123 ERROR [main] com.acme.pay.ConnectionPool : connection refused", " ConnectionPool :", " ConnectionPool :"},
		{"business logger", "2026-12-21 10:00:00.123 ERROR [main] com.acme.pay.SettlementRunner : connection refused", " [TYPE_", " SettlementRunner :"},
		{"placeholder", "ERROR Could not resolve placeholder 'mail.smtp.host' in value", "'mail.smtp.host'", "'mail.smtp.host'"},
		{"setting", "ERROR worker.batch-size must be between 1 and 500", "worker.batch-size must be", "worker.batch-size must be"},
		{"permission", "ERROR principal does not have permission storage.objects.get", "storage.objects.get", "storage.objects.get"},
		{"library", "ERROR libssl.so.3: cannot open shared object file", "libssl.so.3", "libssl.so.3"},
		{"broker of the JVM", "ERROR Connection to node -1 (kafka-bootstrap.messaging.svc/10.0.3.3:9092) could not be established", "]:9092)", "10.0.x.x [IP-1]:9092)"},
		{"version", "ERROR HTTP/1.1 502 from upstream", "HTTP/1.1 502", "HTTP/1.1 502"},
		{"head of nginx", "2026/12/21 10:00:00 [error] 29#29: *1 connection refused", " 29#29: ", " 29#29: "},
		{"head of klog", "E1221 10:00:00.123456 1 reflector.go:44] connection refused", "E1221 10:00:00", "E1221 10:00:00"},
		{"framework", "ERROR django refused the connection", "django refused", "django refused"},
		{"cluster epoch", "ERROR shard map epoch 17 is behind cluster epoch 19", "cluster epoch 19", "cluster epoch 19"},
	} {
		sent := bothModes(tc.line)
		if !strings.Contains(sent["strict"], tc.strict) || !strings.Contains(sent["balanced"], tc.balanced) {
			t.Errorf("%s: strict %q, balanced %q", tc.name, sent["strict"], sent["balanced"])
		}
		for mode, text := range sent {
			if strings.Contains(text, "acme") || strings.Contains(text, "messaging.svc") {
				t.Errorf("%s, %s: a private name was sent: %q", tc.name, mode, text)
			}
		}
	}
}

// A host stays an alias wherever a type, a logger or a setting could stand.
func TestHostsInPlacesOfCode(t *testing.T) {
	for _, host := range []string{"orders.acme.internal", "db.batch.local", "cache.config.svc", "storage.server.example", "api.service.com"} {
		for _, form := range []string{
			"ERROR @@: connection refused",
			"2026-12-21 10:00:00.123 ERROR [main] @@ : connection refused",
			"ERROR property '@@' is invalid",
			"ERROR ${@@} is not set",
			"ERROR @@ must be reachable",
			"ERROR @@=down",
			"ERROR permission @@ denied",
			"ERROR java.lang.IllegalStateException: @@ is not available\n\tat com.acme.Main.run(Main.java:4)",
			"ERROR topic: @@ refused",
			"ERROR unknown option @@",
		} {
			for mode, sent := range bothModes(strings.ReplaceAll(form, "@@", host)) {
				if strings.Contains(sent, host) {
					t.Errorf("%s: %q was sent for %q", mode, sent, form)
				}
			}
		}
	}
}

// The log cannot issue an alias, and one name keeps one alias throughout.
func TestTypeAliases(t *testing.T) {
	log := "2026-12-21 10:00:00.123 ERROR [main] com.acme.pay.SettlementRunner : stopped, see [TYPE_AAAAAAAAAAAAAAAA]\n" +
		"2026-12-21 10:00:01.123 ERROR [main] com.acme.pay.SettlementRunner : connection refused"
	sent := bothModes(log)["strict"]
	if strings.Contains(sent, "[TYPE_AAAA") {
		t.Errorf("an alias written by the log was sent: %q", sent)
	}
	aliases := map[string]bool{}
	for _, m := range aliasForm.FindAllString(sent, -1) {
		aliases[m] = true
	}
	if len(aliases) != 1 {
		t.Errorf("one logger has %d aliases: %q", len(aliases), sent)
	}
}
