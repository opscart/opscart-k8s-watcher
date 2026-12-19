package aianalysis

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func transportConfig(base string) Config {
	return Config{Enabled: true, Provider: ProviderOpenAI, BaseURL: base, APIKey: syntheticAPIKey,
		Model: "fixture", Timeout: 3 * time.Second, AuthMode: AuthModeAPIKey}
}

func TestProviderTransportPolicy(t *testing.T) {
	for _, base := range []string{
		DefaultBaseURL, "https://gateway.example:8443/private/v1", "https://llm.team.svc.cluster.local/v1",
	} {
		if _, err := NewAIProvider(transportConfig(base)); err != nil {
			t.Fatal(err)
		}
	}
	for _, base := range []string{"http://127.0.0.1:19999/v1", "http://[::1]:8080/v1"} {
		cfg := transportConfig(base)
		if p, err := NewAIProvider(cfg); err == nil || p != nil {
			t.Fatal("implicit HTTP allowed")
		}
		cfg.AllowLoopbackHTTP = true
		p, err := NewAIProvider(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tr, ok := p.(*openAIProvider).client.Transport.(*http.Transport)
		if !ok || tr.Proxy != nil {
			t.Fatal("loopback must use direct transport")
		}
		cfg.Provider = ProviderAzureFoundry
		if p, err := NewAIProvider(cfg); err == nil || p != nil {
			t.Fatal("Foundry allowed HTTP")
		}
	}
	for _, base := range []string{
		"http://gateway.example/v1", "http://model.team.svc.cluster.local:8000", "http://10.1.1.2:8000",
		"http://localhost:8080", "http://127.0.0.1.invalid:8080", "http://127.0.0.1", "http://127.0.0.1:0",
		"http://[::ffff:127.0.0.1]:80", "http://[::1%25eth0]:8080", "http://127.0.0.1:65536",
		"http://127.0.0.1:80@private-sentinel.example", "http://127.0.0.1:80/?", "https://gateway.example/#",
		"https://user:private-sentinel@gateway.example", "https://gateway.example/?token=private-sentinel",
		"https://gateway.example/#private-sentinel", "https://:443/v1", "https://gateway.example:",
		"https://gateway.example:private-sentinel", "ftp://127.0.0.1:8080", "//gateway.example",
	} {
		for _, allow := range []bool{false, true} {
			cfg := transportConfig(base)
			cfg.AllowLoopbackHTTP = allow
			p, err := NewAIProvider(cfg)
			if err == nil || p != nil {
				t.Errorf("accepted %s with opt-in %v", base, allow)
				continue
			}
			assertErrorDoesNotContain(t, err, "private-sentinel", syntheticAPIKey, base)
		}
	}
}

func TestProviderTransportEnv(t *testing.T) {
	t.Setenv("OPSCART_AI_ENABLED", "true")
	t.Setenv("OPSCART_AI_ALLOW_LOOPBACK_HTTP", "")
	cfg, err := LoadConfigFromEnv()
	if err != nil || cfg.AllowLoopbackHTTP {
		t.Fatal("expected opt-in off")
	}
	t.Setenv("OPSCART_AI_ALLOW_LOOPBACK_HTTP", "true")
	cfg, err = LoadConfigFromEnv()
	if err != nil || !cfg.AllowLoopbackHTTP {
		t.Fatal("expected explicit opt-in")
	}
	t.Setenv("OPSCART_AI_ALLOW_LOOPBACK_HTTP", "private-sentinel")
	if _, err = LoadConfigFromEnv(); err == nil || strings.Contains(err.Error(), "private-sentinel") {
		t.Fatal("unsafe flag error")
	}
	t.Setenv("OPSCART_AI_ENABLED", "false")
	if cfg, err = LoadConfigFromEnv(); err != nil || cfg.AllowLoopbackHTTP {
		t.Fatal("disabled provider should ignore flag")
	}
}

func TestProviderTransportTLS(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.TLS == nil || r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer "+syntheticAPIKey {
			t.Error("wrong transport, route or authentication")
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	cfg := transportConfig(server.URL + "/v1")
	cfg.AllowLoopbackHTTP = true
	p, err := NewAIProvider(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := syntheticRequest()
	if _, err = p.Analyze(context.Background(), req); err == nil || hits.Load() != 0 {
		t.Fatal("untrusted server received request")
	}
	assertErrorDoesNotContain(t, err, server.URL, syntheticAPIKey)
	// Trust only this fixture's test certificate for the positive control.
	p.(*openAIProvider).client.Transport = server.Client().Transport
	if _, err = p.Analyze(context.Background(), req); err == nil || hits.Load() != 1 {
		t.Fatal("expected one trusted request and fixture HTTP 400")
	}
}
