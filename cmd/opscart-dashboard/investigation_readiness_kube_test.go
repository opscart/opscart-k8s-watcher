package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// openReader opens a reader on api with its own budget.
func openReader(t *testing.T, api *fakeAPI, limits readinessLimits) (*kubeReadinessReader, *readinessBudget) {
	t.Helper()
	budget := newReadinessBudget(limits)
	reader, ok := readinessReaders(api.resolve, nil)(rCluster, budget)
	if !ok {
		t.Fatal("reader not opened")
	}
	return reader.(*kubeReadinessReader), budget
}

func logRequest(maxBytes int64) currentLogRequest {
	return currentLogRequest{namespace: rNamespace, pod: rPod, container: "app", maxBytes: maxBytes}
}

// Opening makes no request. Exact methods, paths, query and authentication
// reach the API, and the budget agrees with the wire.
func TestReadinessKubeRequests(t *testing.T) {
	api := newFakeAPI(t)
	api.logReply = func(*http.Request) *http.Response {
		return textReply(http.StatusOK, logLine(35, "plain line"))
	}
	reader, budget := openReader(t, api, defaultReadinessLimits)
	if api.count() != 0 || len(api.resolved) != 1 || api.resolved[0] != rCluster {
		t.Fatalf("open: requests=%d resolved=%v", api.count(), api.resolved)
	}
	pod, outcome := reader.livePod(t.Context(), rNamespace, rPod)
	if outcome != liveFound || pod.uid != rUID || len(pod.containers) != 2 {
		t.Fatalf("live %s %+v", outcome, pod)
	}
	got := reader.currentLog(t.Context(), logRequest(1024))
	if got.outcome != collectLines || got.bytes != int64(len(logLine(35, "plain line"))) {
		t.Fatalf("log %+v", got)
	}
	want := []apiRequest{
		{http.MethodGet, "/api/v1/namespaces/shop/pods/" + rPod, "", true},
		{http.MethodGet, "/api/v1/namespaces/shop/pods/" + rPod + "/log",
			"container=app&limitBytes=1024&timestamps=true", true},
	}
	reqs := api.requests()
	if len(reqs) != len(want) {
		t.Fatalf("requests %+v", reqs)
	}
	for i := range want {
		if reqs[i] != want[i] {
			t.Fatalf("request %d: %+v, want %+v", i, reqs[i], want[i])
		}
	}
	if budget.usage().Requests != api.count() {
		t.Fatalf("budget %d wire %d", budget.usage().Requests, api.count())
	}
	api.assertClosed(t)
}

// Opening fails closed without a budget, a config or a buildable client.
func TestReadinessKubeOpenFailsClosed(t *testing.T) {
	api := newFakeAPI(t)
	if _, ok := readinessReaders(api.resolve, nil)(rCluster, nil); ok {
		t.Fatal("opened without a budget")
	}
	if readinessReaders(nil, nil) != nil {
		t.Fatal("factory without a config source")
	}
	broken := func(string) (*rest.Config, error) {
		// A custom transport with TLS options is refused by client-go.
		return &rest.Config{Host: "https://x.invalid", Transport: api,
			TLSClientConfig: rest.TLSClientConfig{CAData: []byte("x")}}, nil
	}
	if _, ok := readinessReaders(broken, nil)(rCluster, newReadinessBudget(defaultReadinessLimits)); ok {
		t.Fatal("opened an unbuildable client")
	}
	if api.count() != 0 {
		t.Fatal("open reached the API")
	}
}

// The reader's client keeps the resolved config's own transport wrappers
// and the dashboard's counters, and never changes the resolved config.
func TestReadinessKubeClientConfig(t *testing.T) {
	api := newFakeAPI(t)
	var wrapped int
	shared := &rest.Config{Host: "https://api.cluster.invalid:6443", BearerToken: apiBearer, Transport: api,
		WrapTransport: func(rt http.RoundTripper) http.RoundTripper {
			return roundTripFunc(func(req *http.Request) (*http.Response, error) {
				wrapped++
				return rt.RoundTrip(req)
			})
		}}
	before := *shared
	counters := newAPICounters()
	open := readinessReaders(func(string) (*rest.Config, error) { return shared, nil }, counters)
	reader, ok := open(rCluster, newReadinessBudget(defaultReadinessLimits))
	if !ok {
		t.Fatal("not opened")
	}
	r := reader.(*kubeReadinessReader)
	r.livePod(t.Context(), rNamespace, rPod)
	r.currentLog(t.Context(), logRequest(1024))
	_, _ = r.client.CoreV1().Pods(rNamespace).List(t.Context(), metav1.ListOptions{})
	requests, _ := counters.snapshot().totals()
	if wrapped != 2 || requests != 2 || api.count() != 2 {
		t.Fatalf("wrapped %d counted %d wire %d", wrapped, requests, api.count())
	}
	if shared.QPS != before.QPS || shared.Burst != before.Burst || shared.Host != before.Host {
		t.Fatal("resolved config changed")
	}
}

// Requests other than the one being made, attempts beyond the budget and
// invalid references never reach the API.
func TestReadinessKubeRefusals(t *testing.T) {
	t.Run("budget", func(t *testing.T) {
		api := newFakeAPI(t)
		reader, budget := openReader(t, api, readinessLimits{3, 1, 1024, defaultReadinessLimits.total, 0})
		reader.livePod(t.Context(), rNamespace, rPod)
		if _, outcome := reader.livePod(t.Context(), rNamespace, rPod); outcome != liveFailed {
			t.Fatal(outcome)
		}
		if api.count() != 1 || !budget.wasRefused() || budget.usage().Requests != 1 {
			t.Fatalf("wire %d usage %+v", api.count(), budget.usage())
		}
	})
	t.Run("unintended path", func(t *testing.T) {
		api := newFakeAPI(t)
		reader, budget := openReader(t, api, defaultReadinessLimits)
		if _, err := reader.client.CoreV1().Pods(rNamespace).List(t.Context(), metav1.ListOptions{}); err == nil {
			t.Fatal("list admitted")
		}
		if _, err := reader.client.CoreV1().Secrets(rNamespace).Get(t.Context(), "x", metav1.GetOptions{}); err == nil {
			t.Fatal("secret read admitted")
		}
		if api.count() != 0 || budget.usage().Requests != 0 {
			t.Fatal("unintended request reached the API")
		}
	})
	t.Run("invalid reference", func(t *testing.T) {
		api := newFakeAPI(t)
		reader, _ := openReader(t, api, defaultReadinessLimits)
		reader.livePod(t.Context(), rNamespace, "../secrets")
		got := reader.currentLog(t.Context(), currentLogRequest{namespace: rNamespace, pod: rPod,
			container: "app/../x", maxBytes: 10})
		if got.outcome != collectFailed || api.count() != 0 {
			t.Fatalf("%+v wire %d", got, api.count())
		}
	})
}

// A pod GET is retried at most once and the retry is charged; a log read
// is never retried, Retry-After included, and a failed read never repeats.
func TestReadinessKubeRetries(t *testing.T) {
	throttled := func() *http.Response {
		resp := statusReply(http.StatusTooManyRequests, metav1.StatusReasonTooManyRequests)
		resp.Header.Set("Retry-After", "0")
		return resp
	}
	t.Run("pod", func(t *testing.T) {
		for _, tc := range []struct {
			throttles int
			outcome   liveOutcome
		}{{1, liveFound}, {5, liveFailed}} {
			api := newFakeAPI(t)
			api.podReply = func(n int) *http.Response {
				if n <= tc.throttles {
					return throttled()
				}
				return nil
			}
			reader, budget := openReader(t, api, defaultReadinessLimits)
			if _, outcome := reader.livePod(t.Context(), rNamespace, rPod); outcome != tc.outcome {
				t.Fatalf("throttles=%d: %s", tc.throttles, outcome)
			}
			if api.count() != 2 || budget.usage().Requests != 2 {
				t.Fatalf("throttles=%d: wire %d usage %+v", tc.throttles, api.count(), budget.usage())
			}
			api.assertClosed(t)
		}
	})
	t.Run("log", func(t *testing.T) {
		api := newFakeAPI(t)
		api.logReply = func(*http.Request) *http.Response { return throttled() }
		reader, budget := openReader(t, api, defaultReadinessLimits)
		first := reader.currentLog(t.Context(), logRequest(1024))
		second := reader.currentLog(t.Context(), logRequest(1024))
		if first.outcome != collectFailed || second.outcome != collectFailed ||
			api.count() != 1 || budget.usage().Requests != 1 {
			t.Fatalf("%+v %+v wire %d", first, second, api.count())
		}
		api.assertClosed(t)
	})
}

// Redirects are refused, not followed, and their bodies closed.
func TestReadinessKubeRedirects(t *testing.T) {
	redirect := func() *http.Response {
		resp := textReply(http.StatusFound, "moved")
		resp.Header.Set("Location", "/api/v1/namespaces/shop/pods/other/log")
		return resp
	}
	api := newFakeAPI(t)
	api.podReply = func(int) *http.Response { return redirect() }
	api.logReply = func(*http.Request) *http.Response { return redirect() }
	reader, _ := openReader(t, api, defaultReadinessLimits)
	if _, outcome := reader.livePod(t.Context(), rNamespace, rPod); outcome != liveFailed {
		t.Fatal(outcome)
	}
	if got := reader.currentLog(t.Context(), logRequest(1024)); got.outcome != collectFailed {
		t.Fatalf("%+v", got)
	}
	if api.count() != 2 {
		t.Fatalf("redirect followed: %+v", api.requests())
	}
	api.assertClosed(t)
}

// Consumption is bounded before any buffering, whatever the response.
func TestReadinessKubeBodyLimits(t *testing.T) {
	cases := []struct {
		name    string
		reply   func() *http.Response
		max     int64
		outcome collectOutcome
		bytes   int64
		served  int64 // most body bytes the API may hand out
	}{
		{"ignores LimitBytes", func() *http.Response {
			return streamReply(http.StatusOK, io.NopCloser(endless('x')), 1<<30)
		}, 100, collectTruncated, 100, 100},
		{"chunked", func() *http.Response {
			return streamReply(http.StatusOK, io.NopCloser(endless('\n')), -1)
		}, 4096, collectTruncated, 4096, 4096},
		{"exactly the cap", func() *http.Response {
			return textReply(http.StatusOK, logLine(35, "a"))
		}, int64(len(logLine(35, "a"))), collectTruncated, int64(len(logLine(35, "a"))), int64(len(logLine(35, "a")))},
		{"empty", func() *http.Response { return textReply(http.StatusOK, "") }, 100, collectEmpty, 0, 0},
		{"mid-stream failure", func() *http.Response {
			return streamReply(http.StatusOK, io.NopCloser(&failAfter{strings.NewReader("partial")}), -1)
		}, 100, collectFailed, 7, 7},
		{"oversized error", func() *http.Response {
			resp := streamReply(http.StatusForbidden, io.NopCloser(endless('x')), -1)
			resp.Header.Set("Content-Type", "application/json")
			return resp
		}, 100, collectDenied, 0, 0},
		{"small denial", func() *http.Response {
			return statusReply(http.StatusForbidden, metav1.StatusReasonForbidden)
		}, 100, collectDenied, 0, 0},
		{"encoded", func() *http.Response {
			resp := textReply(http.StatusOK, "\x1f\x8b compressed")
			resp.Header.Set("Content-Encoding", "gzip")
			return resp
		}, 100, collectUnsupported, 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeAPI(t)
			api.logReply = func(*http.Request) *http.Response { return tc.reply() }
			reader, _ := openReader(t, api, defaultReadinessLimits)
			got := reader.currentLog(t.Context(), logRequest(tc.max))
			if got.outcome != tc.outcome || got.bytes != tc.bytes || !got.valid(tc.max) {
				t.Fatalf("%+v", got)
			}
			if api.served() > tc.served || api.count() != 1 {
				t.Fatalf("served %d wire %d", api.served(), api.count())
			}
			api.assertClosed(t)
		})
	}
}

// Live lookups report fixed outcomes and verify returned metadata.
func TestReadinessKubeLiveOutcomes(t *testing.T) {
	other := readinessPodFixture()
	other.Name = "someone-else"
	noStatus := readinessPodFixture()
	noStatus.Status.ContainerStatuses = noStatus.Status.ContainerStatuses[1:]
	cases := []struct {
		name    string
		reply   func(int) *http.Response
		pod     *corev1.Pod
		outcome liveOutcome
	}{
		{"not found", func(int) *http.Response { return statusReply(http.StatusNotFound, metav1.StatusReasonNotFound) },
			nil, liveNotFound},
		{"denied", func(int) *http.Response { return statusReply(http.StatusForbidden, metav1.StatusReasonForbidden) },
			nil, liveDenied},
		{"server error", func(int) *http.Response { return statusReply(http.StatusInternalServerError, "") },
			nil, liveFailed},
		{"transport failure", func(int) *http.Response { return failTransport }, nil, liveFailed},
		{"other pod", nil, other, liveFailed},
		{"malformed", func(int) *http.Response { return textReply(http.StatusOK, "{not json") }, nil, liveFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeAPI(t)
			if tc.pod != nil {
				api.pods = []*corev1.Pod{tc.pod}
			}
			api.podReply = tc.reply
			reader, _ := openReader(t, api, defaultReadinessLimits)
			if _, outcome := reader.livePod(t.Context(), rNamespace, rPod); outcome != tc.outcome {
				t.Fatal(outcome)
			}
			api.assertClosed(t)
		})
	}
	t.Run("missing status", func(t *testing.T) {
		api := newFakeAPI(t, noStatus)
		reader, _ := openReader(t, api, defaultReadinessLimits)
		pod, outcome := reader.livePod(t.Context(), rNamespace, rPod)
		if outcome != liveFound || pod.containers[0].statusKnown {
			t.Fatalf("%s %+v", outcome, pod)
		}
	})
}

// A read interrupted by its deadline reports a timeout with the bytes it
// consumed and no signals.
func TestReadinessKubeDeadline(t *testing.T) {
	api := newFakeAPI(t)
	api.logReply = func(req *http.Request) *http.Response {
		return streamReply(http.StatusOK, io.NopCloser(&blockingBody{ctx: req.Context(),
			data: strings.NewReader(logLine(35, `{"msg":"failed to acquire token","status":401}`))}), -1)
	}
	reader, _ := openReader(t, api, defaultReadinessLimits)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	got := reader.currentLog(ctx, logRequest(1024))
	if got.outcome != collectTimeout || got.bytes == 0 || len(got.signals) != 0 || !got.valid(1024) {
		t.Fatalf("%+v", got)
	}
	api.assertClosed(t)
}

// blockingBody returns its data, then blocks until the request ends.
type blockingBody struct {
	ctx  context.Context
	data *strings.Reader
}

func (b *blockingBody) Read(p []byte) (int, error) {
	if b.data.Len() > 0 {
		return b.data.Read(p)
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}
