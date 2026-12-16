package main

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// fakeAPIServer is a TLS stand-in for a Kubernetes API server. It
// answers namespace LISTs with an empty list and counts them, so tests can
// tell which endpoint a client actually reached. TLS matters: client-go does not send kubeconfig credentials
// over plain HTTP. All hosts are loopback httptest servers; nothing here contacts a real cluster.
type fakeAPIServer struct {
	*httptest.Server
	lists   atomic.Int64
	headers atomic.Value // http.Header of the most recent request
}

func newFakeAPIServer(t *testing.T) *fakeAPIServer {
	t.Helper()
	f := &fakeAPIServer{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.headers.Store(r.Header.Clone())
		if r.URL.Path == "/api/v1/namespaces" {
			f.lists.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"kind":"NamespaceList","apiVersion":"v1","items":[]}`)
	}))
	t.Cleanup(f.Close)
	return f
}

type kubeconfigContext struct {
	name string
	api  *fakeAPIServer
}

// writeKubeconfig writes a synthetic kubeconfig and points KUBECONFIG at
// it (and only it), so developer-machine kubeconfigs never leak into a test.
func writeKubeconfig(t *testing.T, current string, contexts ...kubeconfigContext) {
	t.Helper()
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Config\n")
	if current != "" {
		fmt.Fprintf(&b, "current-context: %s\n", current)
	}
	b.WriteString("clusters:\n")
	for _, c := range contexts {
		ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.api.Certificate().Raw}))
		fmt.Fprintf(&b, "- name: %s-cluster\n  cluster:\n    server: %s\n    certificate-authority-data: %s\n", c.name, c.api.URL, ca)
	}
	b.WriteString("users:\n")
	for _, c := range contexts {
		fmt.Fprintf(&b, "- name: %s-user\n  user:\n    token: synthetic-token-%s\n", c.name, c.name)
	}
	b.WriteString("contexts:\n")
	for _, c := range contexts {
		fmt.Fprintf(&b, "- name: %s\n  context:\n    cluster: %s-cluster\n    user: %s-user\n", c.name, c.name, c.name)
	}
	path := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", path)
}

func listNamespaces(t *testing.T, ctxName string, counters *apiCounters) {
	t.Helper()
	client, err := kubeClientWithCounters(ctxName, counters)
	if err != nil {
		t.Fatalf("kubeClientWithCounters(%q): %v", ctxName, err)
	}
	if _, err := client.CoreV1().Namespaces().List(context.Background(), metav1.ListOptions{}); err != nil {
		t.Fatalf("list namespaces via %q: %v", ctxName, err)
	}
}

func namespaceListCount(c *apiCounters) uint64 {
	return c.snapshot().Requests[apiMetricKey{Operation: "LIST", Resource: "namespaces", Result: "200"}]
}

func TestKubeClientSelectsExplicitContext(t *testing.T) {
	east, west := newFakeAPIServer(t), newFakeAPIServer(t)
	writeKubeconfig(t, "east",
		kubeconfigContext{"east", east},
		kubeconfigContext{"west", west},
	)

	listNamespaces(t, "west", nil)

	if west.lists.Load() != 1 || east.lists.Load() != 0 {
		t.Fatalf("explicit context west reached west=%d east=%d, want 1/0", west.lists.Load(), east.lists.Load())
	}
}

func TestKubeClientContextsUseDistinctEndpointsAndCredentials(t *testing.T) {
	east, west := newFakeAPIServer(t), newFakeAPIServer(t)
	writeKubeconfig(t, "",
		kubeconfigContext{"east", east},
		kubeconfigContext{"west", west},
	)

	listNamespaces(t, "east", nil)
	listNamespaces(t, "west", nil)
	listNamespaces(t, "east", nil)

	if east.lists.Load() != 2 || west.lists.Load() != 1 {
		t.Fatalf("east=%d west=%d, want 2/1", east.lists.Load(), west.lists.Load())
	}
	for name, srv := range map[string]*fakeAPIServer{"east": east, "west": west} {
		got := srv.headers.Load().(http.Header).Get("Authorization")
		if want := "Bearer synthetic-token-" + name; got != want {
			t.Errorf("%s Authorization = %q, want %q", name, got, want)
		}
	}
}

func TestKubeClientEmptyContextUsesCurrentContext(t *testing.T) {
	east, west := newFakeAPIServer(t), newFakeAPIServer(t)
	writeKubeconfig(t, "west",
		kubeconfigContext{"east", east},
		kubeconfigContext{"west", west},
	)
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	listNamespaces(t, "", nil)

	if west.lists.Load() != 1 || east.lists.Load() != 0 {
		t.Fatalf("current-context reached west=%d east=%d, want 1/0", west.lists.Load(), east.lists.Load())
	}
}

func TestKubeClientUnknownContextFails(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "known", kubeconfigContext{"known", srv})

	client, err := kubeClientWithCounters("missing", nil)
	if err == nil || client != nil {
		t.Fatalf("unknown context: client=%v err=%v, want nil client and error", client, err)
	}
	if !strings.Contains(err.Error(), `loading kubeconfig for "missing"`) {
		t.Errorf("error %q does not identify the context", err)
	}
	if srv.lists.Load() != 0 {
		t.Errorf("unknown context must not reach any API server")
	}
}

func TestKubeClientEmptyKubeconfigFails(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "absent"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	_, err := kubeClientWithCounters("", nil)
	if err == nil || !strings.Contains(err.Error(), `loading kubeconfig for "current-context"`) {
		t.Fatalf("err = %v, want kubeconfig load error naming current-context", err)
	}
}

// In-cluster mode cannot be fully exercised without the fixed
// /var/run/secrets service account files. What is verifiable without a
// cluster is the selection logic around it: a named context never attempts
// in-cluster, and an empty context whose in-cluster config is unusable
// falls back to kubeconfig rather than failing.
func TestKubeClientNamedContextIgnoresInClusterEnvironment(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "", kubeconfigContext{"named", srv})
	t.Setenv("KUBERNETES_SERVICE_HOST", "203.0.113.10")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	listNamespaces(t, "named", nil)

	if srv.lists.Load() != 1 {
		t.Fatalf("named context reached %d lists, want 1", srv.lists.Load())
	}
}

func TestKubeClientEmptyContextFallsBackWhenInClusterUnusable(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "only", kubeconfigContext{"only", srv})
	// Host/port set but no readable service account token in the test
	// environment: rest.InClusterConfig fails, so kubeconfig must be used.
	if _, err := rest.InClusterConfig(); err == nil {
		t.Skip("test environment is genuinely in-cluster")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "203.0.113.10")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")

	listNamespaces(t, "", nil)

	if srv.lists.Load() != 1 {
		t.Fatalf("fallback reached %d lists, want 1", srv.lists.Load())
	}
}

func TestKubeClientAppliesQPSAndBurst(t *testing.T) {
	// QPS/Burst are set on the rest.Config and are not readable back from a
	// Clientset, so verify them behaviorally: at client-go's default of
	// QPS 5 / Burst 10, 100 back-to-back requests would take ~18s. Burst 100
	// lets them all through immediately.
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "only", kubeconfigContext{"only", srv})

	client, err := kubeClientWithCounters("only", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 100; i++ {
		if _, err := client.CoreV1().Namespaces().List(context.Background(), metav1.ListOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if srv.lists.Load() != 100 {
		t.Fatalf("lists = %d, want 100", srv.lists.Load())
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("100 requests took %s; client rate limit looks lower than Burst 100", elapsed)
	}
}

func TestKubeClientCountsRequestsLocallyAndProcessWide(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "only", kubeconfigContext{"only", srv})
	local := newAPICounters()
	processBefore := namespaceListCount(processAPICounters)

	listNamespaces(t, "only", local)
	listNamespaces(t, "only", local)

	if got := namespaceListCount(local); got != 2 {
		t.Errorf("local LIST namespaces = %d, want 2", got)
	}
	if got := namespaceListCount(processAPICounters) - processBefore; got != 2 {
		t.Errorf("process-wide LIST namespaces delta = %d, want 2", got)
	}
}

func TestKubeClientNilLocalCountersStillCountsProcessWide(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "only", kubeconfigContext{"only", srv})
	processBefore := namespaceListCount(processAPICounters)

	listNamespaces(t, "only", nil)

	if got := namespaceListCount(processAPICounters) - processBefore; got != 1 {
		t.Errorf("process-wide LIST namespaces delta = %d, want 1", got)
	}
}

func TestWrapKubernetesTransportComposesWithExistingWrapper(t *testing.T) {
	srv := newFakeAPIServer(t)
	local := newAPICounters()
	var previousCalls atomic.Int64

	cfg := &rest.Config{Host: srv.URL}
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			previousCalls.Add(1)
			r = r.Clone(r.Context())
			r.Header.Set("X-Synthetic-Previous", "applied")
			return rt.RoundTrip(r)
		})
	}
	wrapKubernetesTransport(cfg, local)

	rt := cfg.WrapTransport(srv.Client().Transport)
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/namespaces", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if previousCalls.Load() != 1 {
		t.Errorf("previous wrapper calls = %d, want 1", previousCalls.Load())
	}
	if got := srv.headers.Load().(http.Header).Get("X-Synthetic-Previous"); got != "applied" {
		t.Errorf("previous wrapper's header = %q, want applied", got)
	}
	if got := namespaceListCount(local); got != 1 {
		t.Errorf("local LIST namespaces = %d, want 1", got)
	}
	// measuringTransport must be the outermost layer, so it also observes
	// requests that the previous wrapper's transport fails.
	if _, ok := rt.(*measuringTransport); !ok {
		t.Errorf("outermost transport is %T, want *measuringTransport", rt)
	}
}

func TestWrapKubernetesTransportCountsTransportErrors(t *testing.T) {
	local := newAPICounters()
	cfg := &rest.Config{}
	wrapKubernetesTransport(cfg, local)

	failing := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("synthetic transport failure")
	})
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1.invalid/api/v1/namespaces", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.WrapTransport(failing).RoundTrip(req); err == nil {
		t.Fatal("expected the transport error to propagate unchanged")
	}
	if got := local.snapshot().Requests[apiMetricKey{Operation: "LIST", Resource: "namespaces", Result: "error"}]; got != 1 {
		t.Errorf("error result count = %d, want 1", got)
	}
}

func TestKubeClientHonorsCancellation(t *testing.T) {
	srv := newFakeAPIServer(t)
	writeKubeconfig(t, "only", kubeconfigContext{"only", srv})
	client, err := kubeClientWithCounters("only", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := client.CoreV1().Namespaces().List(ctx, metav1.ListOptions{}); err == nil {
		t.Fatal("expected an error from a canceled context")
	}
	if srv.lists.Load() != 0 {
		t.Errorf("canceled request reached the server")
	}
}
