package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const (
	outagePod = "checkout-5d8f7c9b6-xk2lp"
	outageNS  = "shop"
)

// outageServer is a multi-cluster server whose "prod" cluster has a stale
// scan, retained incident history, and a live client whose pod reads are
// scripted by the returned controller.
type outageFixture struct {
	srv *server
	db  store.Store
	// podGet decides the result of a live pod GET; nil means succeed.
	podGet atomic.Value // func() error
	pod    *corev1.Pod
}

func newOutageFixture(t *testing.T, retained bool) *outageFixture {
	t.Helper()
	db, err := store.OpenSQLite(filepath.Join(t.TempDir(), "outage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &outageFixture{db: db, pod: &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: outagePod, Namespace: outageNS, CreationTimestamp: metav1.Now()},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}}}},
	}}
	f.podGet.Store(func() error { return nil })

	if retained {
		for _, cluster := range []string{"prod"} {
			err := db.UpsertIncidents(cluster, "scan-1", []store.IncidentData{{
				Fingerprint: store.WorkloadFingerprintForPod(outageNS, outagePod, store.IssueCrashLoop),
				Namespace:   outageNS, Resource: outagePod, IssueType: store.IssueCrashLoop, Severity: "critical",
				RestartCount: 9, DetailsJSON: `{"message":"retained-detail-marker"}`,
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	f.srv = newServer([]string{"prod", "other"}, db, 0, true)
	f.srv.kubeClientFor = func(name string, _ *apiCounters) (kubernetes.Interface, error) {
		client := fake.NewSimpleClientset(f.pod)
		client.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			if err := f.podGet.Load().(func() error)(); err != nil {
				return true, nil, err
			}
			return false, nil, nil
		})
		return client, nil
	}
	state := f.srv.getState("prod")
	state.scan = activeCrashLoopScan(outagePod, outageNS)
	state.observation.CompletedAt = time.Now().Add(-10 * time.Minute)
	return f
}

func (f *outageFixture) investigate(t *testing.T, cluster string) *httptest.ResponseRecorder {
	t.Helper()
	target := fmt.Sprintf("/investigate?pod=%s&ns=%s&type=crash_loop&cluster=%s", outagePod, outageNS, cluster)
	rec := httptest.NewRecorder()
	f.srv.handleInvestigationPage(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func (f *outageFixture) failPodGet(err error) { f.podGet.Store(func() error { return err }) }
func (f *outageFixture) restore()             { f.podGet.Store(func() error { return nil }) }

const retainedMarker = `data-live-unavailable="true"`

func TestInvestigationDuringOutageShowsRetainedHistory(t *testing.T) {
	f := newOutageFixture(t, true)
	f.failPodGet(&net.OpError{Op: "dial", Err: errors.New("connection refused " + sensitiveDetail)})

	rec := f.investigate(t, "prod")
	body := rec.Body.String()

	if rec.Code != http.StatusOK || !strings.Contains(body, retainedMarker) {
		t.Fatalf("status=%d, want the retained-information page: %.300s", rec.Code, body)
	}
	for _, want := range []string{
		"Live cluster data unavailable",
		"Retained incident information is shown below",
		"Connection failed",
		"Retained incident record",
		"First detected", "Last observed", "Restarts recorded", ">9<", // recorded restart information
		"Incident timeline",
		"Last successful scan:",
		"Cluster status: Stale", // acquisition health, shown only when not Reporting
		`cluster=other`,         // cluster switching stays available
	} {
		if !strings.Contains(body, want) {
			t.Errorf("retained page missing %q", want)
		}
	}
	for _, forbidden := range []string{"no longer exists", "Pod not found", "sensitive-host", "synthetic-token-value", "connection refused"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("retained page contains %q", forbidden)
		}
	}
}

func TestInvestigationDuringOutageWithoutRetainedHistory(t *testing.T) {
	f := newOutageFixture(t, false)
	f.failPodGet(errors.New("synthetic failure"))

	body := f.investigate(t, "prod").Body.String()

	for _, want := range []string{retainedMarker, "No retained history for this incident", "unavailable"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, "Incident timeline") || strings.Contains(body, "Restarts recorded") {
		t.Error("page invents history that was never recorded")
	}
}

// Only a Kubernetes NotFound supports the claim that the pod is gone; every
// other failure must say why the read failed instead.
func TestOnlyActualNotFoundClaimsThePodIsGone(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantGone   bool
		wantReason string
	}{
		{"actual deletion", apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, outagePod), true, ""},
		{"connection refused", &net.OpError{Op: "dial", Err: errors.New("refused")}, false, "Connection failed"},
		{"unauthorized", apierrors.NewUnauthorized(sensitiveDetail), false, "Authentication failed"},
		{"forbidden", apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, outagePod, errors.New(sensitiveDetail)), false, "Permission denied"},
		{"timeout", context.DeadlineExceeded, false, "Request timed out"},
		{"credential provider", fmt.Errorf("Get x: %w", clientconfig.ErrCredentialUnavailable), false, "Credential provider failure"},
		{"unclassified", errors.New("synthetic"), false, "Request failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newOutageFixture(t, true)
			f.failPodGet(tt.err)

			rec := f.investigate(t, "prod")
			body := rec.Body.String()

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			gone := strings.Contains(body, "Pod not found")
			if gone != tt.wantGone {
				t.Fatalf("claims pod gone = %v, want %v", gone, tt.wantGone)
			}
			if tt.wantGone {
				if strings.Contains(body, retainedMarker) {
					t.Error("a confirmed deletion must not be presented as an outage")
				}
				return
			}
			if !strings.Contains(body, retainedMarker) || !strings.Contains(body, tt.wantReason) {
				t.Errorf("want the retained page with reason %q", tt.wantReason)
			}
			for _, leaked := range []string{"sensitive-host", "synthetic-token-value"} {
				if strings.Contains(body, leaked) {
					t.Errorf("page leaks %q", leaked)
				}
			}
		})
	}
}

func TestInvestigationClientConstructionFailureKeepsRetainedView(t *testing.T) {
	f := newOutageFixture(t, true)
	f.srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) {
		return nil, fmt.Errorf("%w: %s", clientconfig.ErrCredentialUnavailable, sensitiveDetail)
	}
	body := f.investigate(t, "prod").Body.String()
	if !strings.Contains(body, retainedMarker) || !strings.Contains(body, "Credential provider failure") {
		t.Fatalf("want retained page labelled as a credential provider failure: %.300s", body)
	}
	if strings.Contains(body, "sensitive-host") {
		t.Error("page leaks provider detail")
	}
}

func TestInvestigationLiveDetailsReturnOnRecovery(t *testing.T) {
	f := newOutageFixture(t, true)
	f.failPodGet(&net.OpError{Op: "dial", Err: errors.New("refused")})
	if !strings.Contains(f.investigate(t, "prod").Body.String(), retainedMarker) {
		t.Fatal("setup: expected the retained page during the outage")
	}

	f.restore()
	f.srv.getState("prod").observation.CompletedAt = time.Now()
	body := f.investigate(t, "prod").Body.String()

	if strings.Contains(body, retainedMarker) || !strings.Contains(body, "Workload investigation") ||
		!strings.Contains(body, "CrashLoopBackOff") || !strings.Contains(body, "Pod Details") && !strings.Contains(body, "Running") {
		t.Fatalf("live investigation did not return after recovery: %.400s", body)
	}
}

// Retained information is looked up per cluster: an outage in one cluster
// must never surface another cluster's incident history for a same-named pod.
func TestRetainedInvestigationNeverLeaksAnotherClustersHistory(t *testing.T) {
	f := newOutageFixture(t, true) // history exists for "prod" only
	f.failPodGet(errors.New("synthetic failure"))
	state := f.srv.getState("other")
	state.scan = activeCrashLoopScan(outagePod, outageNS)
	state.observation.CompletedAt = time.Now().Add(-10 * time.Minute)

	body := f.investigate(t, "other").Body.String()

	if !strings.Contains(body, "No retained history for this incident") || strings.Contains(body, "Restarts recorded") || strings.Contains(body, "Incident timeline") {
		t.Fatalf("cluster \"other\" shows history recorded for \"prod\": %.400s", body)
	}
}

func TestNamespaceAndNodeInvestigationOpenWithoutAnyScan(t *testing.T) {
	f := newOutageFixture(t, false)
	f.srv.getState("prod").scan = nil // never scanned: Unavailable
	// The node route needs a retained incident to open without a scan.
	if err := f.db.UpsertIncidents("prod", "scan-1", []store.IncidentData{{
		Fingerprint: store.Fingerprint("cluster", "Node", "node-a", "MemoryPressure"),
		Resource:    "node-a", IssueType: "MemoryPressure", Severity: "high", DetailsJSON: `{}`,
	}}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{
		"/investigate?ns=shop&type=unprotected_namespace&cluster=prod",
		"/investigate?ns=shop&type=idle_namespace&cluster=prod",
		"/investigate?node=node-a&type=MemoryPressure&cluster=prod",
	} {
		rec := httptest.NewRecorder()
		f.srv.handleInvestigationPage(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("%s: status %d, want the page to open from retained data", target, rec.Code)
		}
	}
}

// Real HTTP semantics through a local TLS API server and the declarative
// credential path: 401 and 403 are reported as such, and an unresponsive API
// is bounded by the live-read timeout without hanging the page.
func TestInvestigationLiveReadsAgainstTLSAPIFailures(t *testing.T) {
	for _, tt := range []struct {
		name   string
		setup  func(*tlsKubeAPI)
		reason string
	}{
		{"HTTP 401", func(a *tlsKubeAPI) { a.status.Store(401) }, "Authentication failed"},
		{"HTTP 403", func(a *tlsKubeAPI) { a.status.Store(403) }, "Permission denied"},
		{"unresponsive API", func(a *tlsKubeAPI) { a.hang.Store(true) }, "Request timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			api := newTLSKubeAPI(t)
			tt.setup(api)
			source := &rotatingToken{}
			remote, _ := remoteFactory(t, api, source)
			f := newOutageFixture(t, true)
			f.srv.clusterList = []string{"prod", "remote"}
			f.srv.kubeClientFor = remote
			state := f.srv.getState("remote")
			state.scan = activeCrashLoopScan(outagePod, outageNS)
			state.observation.CompletedAt = time.Now().Add(-10 * time.Minute)
			old := investigationLiveTimeout
			investigationLiveTimeout = 300 * time.Millisecond
			defer func() { investigationLiveTimeout = old }()

			started := time.Now()
			body := f.investigate(t, "remote").Body.String()

			if elapsed := time.Since(started); elapsed > 5*time.Second {
				t.Fatalf("page took %s; live reads must be bounded", elapsed)
			}
			if !strings.Contains(body, retainedMarker) || !strings.Contains(body, tt.reason) || strings.Contains(body, "Pod not found") {
				t.Fatalf("want retained page with %q: %.400s", tt.reason, body)
			}
		})
	}
}

func TestInvestigationHonorsCallerCancellation(t *testing.T) {
	api := newTLSKubeAPI(t)
	api.hang.Store(true)
	remote, _ := remoteFactory(t, api, &rotatingToken{})
	f := newOutageFixture(t, true)
	f.srv.clusterList = []string{"prod", "remote"}
	f.srv.kubeClientFor = remote
	f.srv.getState("remote").scan = activeCrashLoopScan(outagePod, outageNS)

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/investigate?pod=%s&ns=%s&type=crash_loop&cluster=remote", outagePod, outageNS), nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { f.srv.handleInvestigationPage(rec, req); close(done) }()
	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler ignored caller cancellation")
	}
	if strings.Contains(rec.Body.String(), "Pod not found") {
		t.Error("a canceled request must not claim the pod is gone")
	}
}

func TestLogEndpointDistinguishesNotFoundFromFailures(t *testing.T) {
	for _, tt := range []struct {
		name       string
		err        error
		wantStatus int
		wantText   string
	}{
		{"pod deleted", apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "x"), http.StatusNotFound, "pod not found"},
		{"401", apierrors.NewUnauthorized(sensitiveDetail), http.StatusBadGateway, "authentication failed"},
		{"403", apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "x", errors.New(sensitiveDetail)), http.StatusBadGateway, "permission denied"},
		{"connection", &net.OpError{Op: "dial", Err: errors.New("refused")}, http.StatusBadGateway, "connection failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := newContainerLogTestServer(t)
			client := fake.NewSimpleClientset()
			client.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, tt.err })
			srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }

			req := httptest.NewRequest(http.MethodGet,
				"/api/investigation/logs?pod=fraud-detection-abc123&ns=payments&container=app&type=crash_loop&cluster="+bogusClusterCtx, nil)
			rec := httptest.NewRecorder()
			srv.handleInvestigationLogs(rec, req)

			if rec.Code != tt.wantStatus || !strings.Contains(rec.Body.String(), tt.wantText) {
				t.Fatalf("got %d %s, want %d containing %q", rec.Code, rec.Body.String(), tt.wantStatus, tt.wantText)
			}
			if strings.Contains(rec.Body.String(), "sensitive-host") {
				t.Error("response leaks provider detail")
			}
		})
	}
}

// A failed live read for one investigation says nothing about the cluster's
// acquisition health: the notice must not claim the cluster is "Reporting"
// next to unavailable data, and the failure must not change availability.
func TestLiveReadFailureDoesNotChangeClusterAvailability(t *testing.T) {
	for _, tt := range []struct {
		name   string
		break_ func(*outageFixture)
	}{
		{"pod read fails", func(f *outageFixture) { f.failPodGet(&net.OpError{Op: "dial", Err: errors.New("refused")}) }},
		{"client cannot be built", func(f *outageFixture) {
			f.srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) {
				return nil, errors.New("synthetic construction failure " + sensitiveDetail)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newOutageFixture(t, true)
			f.srv.getState("prod").observation.CompletedAt = time.Now() // acquisition is Reporting
			tt.break_(f)

			body := f.investigate(t, "prod").Body.String()

			for _, want := range []string{retainedMarker, "Live cluster data unavailable", "Retained incident information is shown below", "Last successful scan:"} {
				if !strings.Contains(body, want) {
					t.Errorf("page missing %q", want)
				}
			}
			for _, contradictory := range []string{"Cluster Reporting", "Cluster status:", "Client configuration error", "sensitive-host"} {
				if strings.Contains(body, contradictory) {
					t.Errorf("page contains %q", contradictory)
				}
			}
			state := f.srv.getState("prod")
			if av := state.availability(time.Now()); av.State != availReporting || av.Reason != "" {
				t.Fatalf("availability = %+v after a single failed read, want it unchanged (Reporting)", av)
			}
			if state.initFailure != "" || state.acquisitionRuntime() != nil {
				t.Fatal("a live-read failure must not be recorded as an acquisition failure")
			}
		})
	}
}

// The cluster-level status appears only when acquisition itself is not
// Reporting, and the generic stale banner is not stacked on the page's own
// notice.
func TestRetainedNoticeShowsClusterStatusOnlyWhenNotReportingAndNotDuplicated(t *testing.T) {
	f := newOutageFixture(t, true)
	f.failPodGet(errors.New("synthetic failure"))
	mux := f.srv.withStaleNotice(http.HandlerFunc(f.srv.handleInvestigationPage))
	target := fmt.Sprintf("/investigate?pod=%s&ns=%s&type=crash_loop&cluster=prod", outagePod, outageNS)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil)) // fixture scan is 10 minutes old: Stale
	body := rec.Body.String()
	if !strings.Contains(body, "Cluster status: Stale") {
		t.Error("a Stale cluster's status should be stated once, in the notice")
	}
	if strings.Contains(body, "cluster-banner") {
		t.Error("the generic stale banner duplicates the page's own notice")
	}
	if rec.Header().Get("X-OpsCart-Data-Status") != "stale" {
		t.Error("stale data headers must still be set")
	}

	f.srv.getState("prod").observation.CompletedAt = time.Now()
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if strings.Contains(rec.Body.String(), "Cluster status:") {
		t.Error("a Reporting cluster's status must not be repeated")
	}
}
