package acquisition

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// apiMode is how the fake API server currently behaves.
type apiMode int32

const (
	apiHealthy apiMode = iota
	// apiHang accepts connections but never answers new requests, and leaves
	// established watches open and silent: a black-holed network path.
	apiHang
	// apiRejectAuth answers every request with 401.
	apiRejectAuth
	// apiRejectPerm answers every request with 403.
	apiRejectPerm
)

// listKinds maps each watched resource's plural name to its list kind.
var listKinds = map[string]string{
	"nodes": "NodeList", "pods": "PodList", "namespaces": "NamespaceList",
	"persistentvolumeclaims": "PersistentVolumeClaimList", "persistentvolumes": "PersistentVolumeList",
	"deployments": "DeploymentList", "statefulsets": "StatefulSetList", "replicasets": "ReplicaSetList",
	"services": "ServiceList", "ingresses": "IngressList", "networkpolicies": "NetworkPolicyList",
	"jobs": "JobList", "cronjobs": "CronJobList", "horizontalpodautoscalers": "HorizontalPodAutoscalerList",
	"endpointslices": "EndpointSliceList", "events": "EventList", "daemonsets": "DaemonSetList",
}

// fakeAPI is a local TLS Kubernetes API server: every watched kind lists
// empty and watches stay open until the server changes mode or stops. It
// exercises the real HTTP transport, which fake clientsets bypass.
type fakeAPI struct {
	srv  *httptest.Server
	mode atomic.Int32

	probes  atomic.Int64
	lists   atomic.Int64
	watches atomic.Int64
	hanging atomic.Int64 // requests currently held by apiHang

	mu      sync.Mutex
	release chan struct{} // closed to unblock hung requests

	// throttled names one resource whose WATCH requests get 429; empty when
	// none. Other kinds are unaffected.
	throttled atomic.Value // string

	// expired names one resource whose WATCH requests are accepted and then
	// answered with 410 Gone inside the stream; empty when none.
	expired atomic.Value // string

	// held names one resource whose LIST requests are not answered until the
	// mode is next set. A fake clientset cannot do this: it runs every
	// reactor under one lock, so one blocked LIST blocks them all.
	held atomic.Value // string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{release: make(chan struct{})}
	f.throttled.Store("")
	f.expired.Store("")
	f.held.Store("")
	f.listen(t, nil)
	t.Cleanup(func() {
		f.setMode(apiHealthy)
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

// listen serves over TLS with HTTP/2, on l when given.
func (f *fakeAPI) listen(t *testing.T, l net.Listener) {
	t.Helper()
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	if l != nil {
		f.srv.Listener.Close()
		f.srv.Listener = l
	}
	f.srv.EnableHTTP2 = true
	f.srv.StartTLS()
}

// restart brings a stopped server back on the same address, as an API server
// does when its host starts again.
func (f *fakeAPI) restart(t *testing.T) {
	t.Helper()
	addr := f.srv.Listener.Addr().String()
	f.srv.CloseClientConnections() // a held watch would block Close
	f.srv.Close()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("relisten on %s: %v", addr, err)
	}
	f.listen(t, l)
}

// dropConnections closes every client connection, ending every watch; the
// server keeps accepting new ones.
func (f *fakeAPI) dropConnections() { f.srv.CloseClientConnections() }

func (f *fakeAPI) setMode(m apiMode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode.Store(int32(m))
	if m != apiHang {
		close(f.release)
		f.release = make(chan struct{})
	}
}

func (f *fakeAPI) hung() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.release
}

// client builds a clientset against the fake server over its real TLS
// listener; wrap, when given, wraps the transport.
func (f *fakeAPI) client(t *testing.T, wrap ...func(http.RoundTripper) http.RoundTripper) kubernetes.Interface {
	t.Helper()
	cfg := &rest.Config{Host: f.srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}
	if len(wrap) > 0 {
		cfg.WrapTransport = wrap[0]
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	switch apiMode(f.mode.Load()) {
	case apiRejectAuth:
		writeStatus(w, http.StatusUnauthorized, "Unauthorized")
		return
	case apiRejectPerm:
		writeStatus(w, http.StatusForbidden, "Forbidden")
		return
	case apiHang:
		f.hanging.Add(1)
		defer f.hanging.Add(-1)
		select {
		case <-f.hung():
		case <-r.Context().Done():
			return
		}
	}
	if r.URL.Path == "/version" {
		f.probes.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"major": "1", "minor": "29"})
		return
	}
	segments := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	resource := segments[len(segments)-1]
	kind, ok := listKinds[resource]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.URL.Query().Get("watch") == "true" {
		if resource == f.throttled.Load().(string) {
			writeStatus(w, http.StatusTooManyRequests, "TooManyRequests")
			return
		}
		f.watches.Add(1)
		if resource == f.expired.Load().(string) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "ERROR", "object": map[string]any{
				"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Expired", "code": http.StatusGone,
			}})
			return
		}
		f.holdWatch(w, r)
		return
	}
	if resource == f.held.Load().(string) {
		select {
		case <-f.hung():
		case <-r.Context().Done():
			return
		}
	}
	f.lists.Add(1)
	apiVersion := "v1"
	if segments[0] == "apis" {
		apiVersion = segments[1] + "/" + segments[2]
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": kind, "apiVersion": apiVersion,
		"metadata": map[string]string{"resourceVersion": "1"}, "items": []any{},
	})
}

// holdWatch keeps a watch open and silent until the client or server ends it.
func (f *fakeAPI) holdWatch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}
	<-r.Context().Done()
}

func writeStatus(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"kind": "Status", "apiVersion": "v1", "status": "Failure",
		"reason": reason, "code": code, "message": "synthetic",
	})
}

// stop makes the server disappear: the listener closes and every
// established connection (including watches) is dropped. The listener closes
// first, so a reflector reconnecting at once cannot land on a live
// connection.
func (f *fakeAPI) stop() {
	f.srv.Listener.Close()
	f.srv.CloseClientConnections()
}

// fastLiveness detects an outage in under a second: 400ms + 110ms + 300ms.
// Its StaleAfter equals Interval+Timeout, the smallest value that keeps
// DetectionBound's first term at StaleAfter.
var fastLiveness = Liveness{
	Interval: 100 * time.Millisecond, Timeout: 300 * time.Millisecond, StaleAfter: 400 * time.Millisecond,
}

// startOnAPI starts a runtime on client with fastLiveness and waits until it
// is HEALTHY and its watches are older than one second: client-go treats a
// watch that ends sooner, with no events, as an error and relists, which real
// minutes-long watches never do.
func startOnAPI(t *testing.T, client kubernetes.Interface) (*Runtime, context.CancelFunc) {
	t.Helper()
	rt := NewRuntime("cluster-a", client)
	rt.SetLiveness(fastLiveness)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt.Start(ctx)
	waitFor(t, 15*time.Second, func() bool {
		return acquisition(rt) == clusterstate.AcquisitionHealthy
	})
	time.Sleep(1200 * time.Millisecond)
	return rt, cancel
}

// untilState waits for rt to reach want, failing after timeout.
func untilState(t *testing.T, rt *Runtime, want clusterstate.AcquisitionState, timeout time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	deadline := start.Add(timeout)
	for time.Now().Before(deadline) {
		if rt.ClusterState().Latest().Acquisition() == want {
			return time.Since(start)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("acquisition = %s (failure %q) after %s, want %s",
		rt.ClusterState().Latest().Acquisition(), rt.Failure(), timeout, want)
	return 0
}
