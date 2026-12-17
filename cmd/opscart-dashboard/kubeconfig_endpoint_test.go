package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/rest"
)

// writeKubeconfig points context "local" at server with a static token,
// trusting api's certificate, and returns the kubeconfig path.
func writeLocalKubeconfig(t *testing.T, path string, api *tlsKubeAPI, token string) {
	t.Helper()
	ca := filepath.Join(filepath.Dir(path), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := "apiVersion: v1\nkind: Config\ncurrent-context: local\n" +
		"clusters:\n- name: local\n  cluster:\n    server: " + api.URL + "\n    certificate-authority: " + ca + "\n" +
		"users:\n- name: local\n  user:\n    token: " + token + "\n" +
		"contexts:\n- name: local\n  context:\n    cluster: local\n    user: local\n"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// moveTo brings a stopped API back on a new port with the same handler and
// certificate, as when a local cluster restarts behind a new forwarded port.
func (a *tlsKubeAPI) moveTo(t *testing.T) {
	t.Helper()
	handler := a.Config.Handler
	a.CloseClientConnections()
	a.Server.Close()
	next := httptest.NewUnstartedServer(handler)
	next.StartTLS()
	a.Server = next
	t.Cleanup(func() {
		next.CloseClientConnections()
		next.Close()
	})
}

// A kubeconfig-based cluster whose API restarts on a new address, written
// into kubeconfig by its tooling, recovers without a dashboard restart.
func TestClusterFollowsMovedKubeconfigEndpoint(t *testing.T) {
	kubeconfig := filepath.Join(t.TempDir(), "config")
	api := newTLSKubeAPI(t)
	writeLocalKubeconfig(t, kubeconfig, api, "local-token")
	t.Setenv("KUBECONFIG", kubeconfig)

	srv := newServer([]string{"local"}, nil, 0, false)
	srv.liveness = outageLiveness
	// newServer's default factory is the production kubeconfig path.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { stopStartup(t, cancel, srv) })
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond) // age watches past client-go's short-watch check

	api.stop()
	untilTrue(t, 20*time.Second, "the stopped cluster to turn stale", func() bool {
		return availabilityOf(srv, "local").State == availStale
	})
	before := lastScanOf(srv, "local")

	api.moveTo(t)
	writeLocalKubeconfig(t, kubeconfig, api, "local-token")
	// Reflector retries back off up to 30s with full jitter; the kubeconfig
	// recheck adds at most endpointRecheck.
	untilTrue(t, 90*time.Second, "the moved cluster to report again", func() bool {
		return availabilityOf(srv, "local").State == availReporting
	})
	if !lastScanOf(srv, "local").After(before) {
		t.Fatal("recovery must come from a new analysis pass")
	}
}

func endpointUnderTest(t *testing.T, built string, reload func() (*rest.Config, error)) *kubeEndpoint {
	t.Helper()
	cfg := &rest.Config{Host: built, BearerToken: "token-a"}
	followKubeconfig("local", cfg, reload)
	rt := cfg.WrapTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, os.ErrDeadlineExceeded
	}))
	return rt.(*endpointTransport).endpoint
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Only a port change of the same verified HTTPS endpoint is followed: a
// client never downgrades transport security, and never sends its
// credentials to a server configured differently.
func TestMovedEndpointIsFollowedOnlyWithItsIdentity(t *testing.T) {
	https := func(host string) rest.Config { return rest.Config{Host: host, BearerToken: "token-a"} }
	for _, tt := range []struct {
		name   string
		next   rest.Config
		follow bool
	}{
		{"loopback port change", https("https://127.0.0.1:7002"), true},
		{"scheme downgrade to HTTP", https("http://127.0.0.1:7002"), false},
		{"scheme downgrade on the same port", https("http://127.0.0.1:7001"), false},
		{"hostname change", https("https://198.51.100.7:7001"), false},
		{"hostname change to a name", https("https://api.example.test:7002"), false},
		{"URL credentials", https("https://user:pass@127.0.0.1:7002"), false},
		{"query string", https("https://127.0.0.1:7002?target=elsewhere"), false},
		{"fragment", https("https://127.0.0.1:7002#frag"), false},
		{"TLS verification disabled", rest.Config{Host: "https://127.0.0.1:7002", BearerToken: "token-a",
			TLSClientConfig: rest.TLSClientConfig{Insecure: true}}, false},
		{"new credentials", rest.Config{Host: "https://127.0.0.1:7002", BearerToken: "token-b"}, false},
		{"new trust roots", rest.Config{Host: "https://127.0.0.1:7002", BearerToken: "token-a",
			TLSClientConfig: rest.TLSClientConfig{CAFile: "/other/ca.pem"}}, false},
		{"new TLS server name", rest.Config{Host: "https://127.0.0.1:7002", BearerToken: "token-a",
			TLSClientConfig: rest.TLSClientConfig{ServerName: "other.example.test"}}, false},
		{"new path", https("https://127.0.0.1:7002/proxy"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			next := tt.next
			e := endpointUnderTest(t, "https://127.0.0.1:7001", func() (*rest.Config, error) { return &next, nil })
			e.check()
			cur := e.current.Load()
			if moved := cur != e.built; moved != tt.follow {
				t.Fatalf("followed = %v, want %v", moved, tt.follow)
			}
			if cur.Scheme != "https" || cur.Hostname() != "127.0.0.1" {
				t.Fatalf("now addressing %s", cur.Redacted())
			}
		})
	}
}

// A client whose own endpoint is not verified HTTPS never follows anything.
func TestUnverifiedEndpointNeverFollows(t *testing.T) {
	for _, cfg := range []*rest.Config{
		{Host: "http://127.0.0.1:7001"},
		{Host: "https://127.0.0.1:7001", TLSClientConfig: rest.TLSClientConfig{Insecure: true}},
		{Host: "https://127.0.0.1:7001?x=1"},
	} {
		followKubeconfig("local", cfg, func() (*rest.Config, error) {
			return &rest.Config{Host: "https://127.0.0.1:7002"}, nil
		})
		if cfg.WrapTransport != nil {
			t.Fatalf("%s must not follow", cfg.Host)
		}
	}
}

// Refused changes are logged without the address or any credential.
func TestRefusedEndpointLogsNoSensitiveValues(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	next := rest.Config{Host: "http://user:s3cret@127.0.0.1:7002?token=abc", BearerToken: "token-a"}
	e := endpointUnderTest(t, "https://127.0.0.1:7001", func() (*rest.Config, error) { return &next, nil })
	e.check()
	out := buf.String()
	if !strings.Contains(out, "not followed") {
		t.Fatalf("the refusal must be logged: %q", out)
	}
	for _, secret := range []string{"s3cret", "user", "token", "7002", "127.0.0.1"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log exposes %q: %q", secret, out)
		}
	}
}

// Requests are readdressed once the endpoint moved, a failure triggers at
// most one recheck per interval, and a request canceled by its caller
// triggers none.
func TestEndpointTransportReaddressesAndRechecksSparingly(t *testing.T) {
	var reloads int
	next := &rest.Config{Host: "https://127.0.0.1:7002", BearerToken: "token-a"}
	cfg := &rest.Config{Host: "https://127.0.0.1:7001", BearerToken: "token-a"}
	followKubeconfig("local", cfg, func() (*rest.Config, error) { reloads++; return next, nil })
	var hosts []string
	rt := cfg.WrapTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Host)
		return nil, os.ErrDeadlineExceeded
	}))
	get := func(ctx context.Context) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1:7001/version", nil)
		_, _ = rt.RoundTrip(req)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	get(canceled)
	if reloads != 0 {
		t.Fatal("a canceled request must not recheck kubeconfig")
	}
	get(context.Background())
	get(context.Background())
	get(context.Background())
	if reloads != 1 {
		t.Fatalf("kubeconfig reloaded %d times, want once per interval", reloads)
	}
	if want := []string{"127.0.0.1:7001", "127.0.0.1:7001", "127.0.0.1:7002", "127.0.0.1:7002"}; len(hosts) != 4 || hosts[2] != want[2] || hosts[1] != want[1] {
		t.Fatalf("requests went to %v, want %v", hosts, want)
	}
}
