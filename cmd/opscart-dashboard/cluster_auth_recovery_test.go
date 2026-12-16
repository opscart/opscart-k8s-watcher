package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// tlsKubeAPI is a local TLS stand-in for a remote Kubernetes API server. It
// answers every LIST with an empty collection and holds every WATCH open, and
// can be switched to reject requests the way an API server does for a bad
// credential (401) or a missing permission (403).
type tlsKubeAPI struct {
	*httptest.Server
	status atomic.Int32 // 0 = serve normally, else the rejection status
	hang   atomic.Bool  // accept requests but never answer them
	mu     sync.Mutex
	tokens map[string]bool
}

func newTLSKubeAPI(t *testing.T) *tlsKubeAPI {
	t.Helper()
	api := &tlsKubeAPI{tokens: map[string]bool{}}
	api.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.tokens[r.Header.Get("Authorization")] = true
		api.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if api.hang.Load() {
			<-r.Context().Done()
			return
		}
		switch code := int(api.status.Load()); code {
		case http.StatusUnauthorized:
			w.WriteHeader(code)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Unauthorized","code":401}`)
		case http.StatusForbidden:
			w.WriteHeader(code)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403}`)
		default:
			if r.URL.Query().Get("watch") == "true" {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[]}`)
		}
	}))
	t.Cleanup(api.Close)
	return api
}

func (a *tlsKubeAPI) tokensSeen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for token := range a.tokens {
		out = append(out, token)
	}
	return out
}

// rotatingToken is a fake credential provider: each call yields a new token,
// and it can be made to fail like an unavailable identity service.
type rotatingToken struct {
	calls atomic.Int64
	fail  atomic.Bool
}

func (r *rotatingToken) Token(context.Context) (string, error) {
	if r.fail.Load() {
		return "", errors.New("synthetic provider outage " + sensitiveDetail)
	}
	return fmt.Sprintf("synthetic-token-%d", r.calls.Add(1)), nil
}

// remoteFactory builds the declarative-configuration client for one remote
// cluster served by api, and counts how often a client (and a credential
// source) is constructed.
func remoteFactory(t *testing.T, api *tlsKubeAPI, source clientconfig.TokenSource) (kubeClientFactory, *atomic.Int64) {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := clientconfig.Parse([]byte("clusters:\n  - name: remote\n    server: " + api.URL + "\n    caFile: " + ca + "\n    auth:\n      type: azure-workload-identity\n"))
	if err != nil {
		t.Fatal(err)
	}
	var sourceCalls atomic.Int64
	build := configuredClients(map[string]clientconfig.Spec{"remote": cfg.Clusters[0]}, func() (clientconfig.TokenSource, error) {
		sourceCalls.Add(1)
		return source, nil
	})
	return build, &sourceCalls
}

func TestRemoteClusterRecoversFromRejectionWhileLocalKeepsServing(t *testing.T) {
	for _, tt := range []struct {
		name       string
		reject     int32
		providerUp bool
		reason     string
	}{
		{"HTTP 401 then valid authentication", http.StatusUnauthorized, true, "Authentication failed"},
		{"HTTP 403 then restored authorization", http.StatusForbidden, true, "Permission denied"},
		{"credential provider outage then recovery", 0, false, "Credential unavailable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel() // each case waits on client-go's reflector backoff
			api := newTLSKubeAPI(t)
			api.status.Store(tt.reject)
			source := &rotatingToken{}
			source.fail.Store(!tt.providerUp)
			remote, clientBuilds := remoteFactory(t, api, source)

			srv := newServer([]string{"local", "remote"}, nil, 0, false)
			srv.kubeClientFor = func(name string, c *apiCounters) (kubernetes.Interface, error) {
				if name == "remote" {
					return remote(name, c)
				}
				return fake.NewSimpleClientset(), nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(func() { stopStartup(t, cancel, srv) })
			if err := srv.startClusters(ctx); err != nil {
				t.Fatal(err)
			}

			untilTrue(t, 20*time.Second, "remote to report "+tt.reason, func() bool {
				av := availabilityOf(srv, "remote")
				return av.State == availUnavailable && av.Reason == tt.reason
			})
			untilTrue(t, 20*time.Second, "local to keep reporting", hasScan(srv, "local"))
			if av := availabilityOf(srv, "local"); av.State != availReporting {
				t.Fatalf("local availability = %+v while remote fails, want Reporting", av)
			}

			// Restore access: recovery must need no restart and no new client.
			api.status.Store(0)
			source.fail.Store(false)
			untilTrue(t, 30*time.Second, "remote to recover and report", hasScan(srv, "remote"))
			if av := availabilityOf(srv, "remote"); av.State != availReporting || av.Reason != "" {
				t.Fatalf("remote availability = %+v after recovery, want Reporting", av)
			}
			if got := clientBuilds.Load(); got != 1 {
				t.Fatalf("credential source/client constructed %d times, want exactly 1 across the outage", got)
			}
		})
	}
}

// A credential that rotates between requests reaches the server fresh each
// time while the informers' client is built once.
func TestRemoteCredentialRotatesWithoutRebuildingClient(t *testing.T) {
	api := newTLSKubeAPI(t)
	source := &rotatingToken{}
	remote, clientBuilds := remoteFactory(t, api, source)
	srv := newServer([]string{"local", "remote"}, nil, 0, false)
	srv.kubeClientFor = func(name string, c *apiCounters) (kubernetes.Interface, error) {
		if name == "remote" {
			return remote(name, c)
		}
		return fake.NewSimpleClientset(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { stopStartup(t, cancel, srv) })
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}
	untilTrue(t, 20*time.Second, "remote to report", hasScan(srv, "remote"))

	if seen := api.tokensSeen(); len(seen) < 2 {
		t.Fatalf("server saw %d distinct credentials, want a fresh one per request: %v", len(seen), seen)
	}
	for _, header := range api.tokensSeen() {
		if header == "" || header == "Bearer " {
			t.Fatalf("a request reached the server without a credential: %q", header)
		}
	}
	if got := clientBuilds.Load(); got != 1 {
		t.Fatalf("client constructed %d times, want 1", got)
	}
}

// Local simulation of a pod whose workload identity is not (yet) injected: the
// remote cluster is Unavailable with a sanitized credential category while the
// other cluster keeps serving, and it joins automatically — through the
// background retry, no restart — once the identity appears.
func TestWorkloadIdentityInitializationFailureIsIsolatedAndRetried(t *testing.T) {
	for _, name := range []string{"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_FEDERATED_TOKEN_FILE"} {
		t.Setenv(name, "restored-by-cleanup")
		os.Unsetenv(name) // not injected, as on a pod the webhook did not mutate
	}
	api := newTLSKubeAPI(t) // supplies the CA and URL only; no request is ever sent without a token
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := clientconfig.Parse([]byte("clusters:\n  - name: remote\n    server: " + api.URL + "\n    caFile: " + ca + "\n    auth:\n      type: azure-workload-identity\n"))
	if err != nil {
		t.Fatal(err)
	}
	var shared sharedAKSCredential
	remote := configuredClients(map[string]clientconfig.Spec{"remote": cfg.Clusters[0]}, shared.get)

	// The factory's failure is classified, retryable and leaks nothing.
	_, buildErr := remote("remote", nil)
	if buildErr == nil || !errors.Is(buildErr, clientconfig.ErrCredentialUnavailable) {
		t.Fatalf("factory error = %v, want a credential-unavailable failure", buildErr)
	}
	if got := classifyClientError(buildErr); got != acquisition.FailureCredential {
		t.Fatalf("classification = %q, want credential", got)
	}
	if strings.Contains(buildErr.Error(), api.URL) {
		t.Errorf("error exposes the endpoint: %v", buildErr)
	}

	srv := newServer([]string{"local", "remote"}, nil, 0, false)
	srv.clientRetry = clientRetry{initial: time.Millisecond, max: 5 * time.Millisecond, wait: (&retryClock{}).wait}
	srv.kubeClientFor = func(name string, c *apiCounters) (kubernetes.Interface, error) {
		if name == "remote" {
			return remote(name, c)
		}
		return fake.NewSimpleClientset(), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { stopStartup(t, cancel, srv) })
	if err := srv.startClusters(ctx); err != nil {
		t.Fatal(err)
	}

	untilTrue(t, 20*time.Second, "local to report while remote lacks an identity", hasScan(srv, "local"))
	if av := availabilityOf(srv, "remote"); av.State != availUnavailable || av.Reason != "Credential unavailable" {
		t.Fatalf("remote availability = %+v, want Unavailable / Credential unavailable", av)
	}
	if srv.getState("remote").acquisitionRuntime() != nil {
		t.Fatal("a runtime must not exist before a client could be built")
	}

	// The identity is injected (synthetic values, no token file yet).
	os.Setenv("AZURE_CLIENT_ID", "00000000-0000-4000-8000-000000000002")
	os.Setenv("AZURE_TENANT_ID", "00000000-0000-4000-8000-000000000001")
	os.Setenv("AZURE_FEDERATED_TOKEN_FILE", filepath.Join(t.TempDir(), "assertion"))
	untilTrue(t, 20*time.Second, "the retry to build the remote client", func() bool {
		return srv.getState("remote").acquisitionRuntime() != nil
	})
	if av := availabilityOf(srv, "local"); av.State != availReporting {
		t.Fatalf("local availability = %+v, want it unaffected", av)
	}
}
