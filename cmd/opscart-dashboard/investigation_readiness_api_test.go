package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// fakeAPI is a counting synthetic Kubernetes API that client-go reaches
// through its real request path: the reader's rest.Config uses it as the
// base transport, under client-go's authentication wrappers, the dashboard's
// measuring transport and the readiness transport. Every request that
// reaches it is recorded, so it counts the wire independently of the
// budget. It answers only the scenario pod and its log.
type fakeAPI struct {
	t *testing.T

	mu       sync.Mutex
	pods     []*corev1.Pod // successive pod GET answers; the last repeats
	podReply func(n int) *http.Response
	logReply func(req *http.Request) *http.Response
	hook     func(n int, req *http.Request) // before answering request n, counted from 1
	reqs     []apiRequest
	bodies   []*trackedBody
	resolved []string // raw contexts the resolver was asked for
}

type apiRequest struct {
	method, path, query string
	bearer              bool
}

const apiBearer = "fixture-bearer"

func newFakeAPI(t *testing.T, pods ...*corev1.Pod) *fakeAPI {
	if len(pods) == 0 {
		pods = []*corev1.Pod{readinessPodFixture()}
	}
	return &fakeAPI{t: t, pods: pods, logReply: func(*http.Request) *http.Response {
		return textReply(http.StatusOK, "")
	}}
}

// resolve is the reader's config source: a fresh config each call, with
// bearer authentication so the request path includes client-go's wrappers.
func (f *fakeAPI) resolve(context string) (*rest.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolved = append(f.resolved, context)
	return &rest.Config{Host: "https://api.cluster.invalid:6443", BearerToken: apiBearer, Transport: f}, nil
}

func (f *fakeAPI) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, apiRequest{req.Method, req.URL.Path, req.URL.RawQuery,
		req.Header.Get("Authorization") == "Bearer "+apiBearer})
	n := len(f.reqs)
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(n, req)
	}
	var resp *http.Response
	if strings.HasSuffix(req.URL.Path, "/log") {
		resp = f.logReply(req)
	} else {
		resp = f.podResponse(n)
	}
	if resp == nil || resp == failTransport {
		return nil, errors.New("fixture transport failure")
	}
	tracked := &trackedBody{rc: resp.Body}
	f.mu.Lock()
	f.bodies = append(f.bodies, tracked)
	f.mu.Unlock()
	resp.Body, resp.Request = tracked, req
	return resp, nil
}

func (f *fakeAPI) podResponse(n int) *http.Response {
	f.mu.Lock()
	calls := 0
	for _, r := range f.reqs[:n] {
		if !strings.HasSuffix(r.path, "/log") {
			calls++
		}
	}
	reply := f.podReply
	pod := f.pods[min(calls, len(f.pods))-1]
	f.mu.Unlock()
	if reply != nil {
		if resp := reply(calls); resp != nil {
			return resp
		}
	}
	pod = pod.DeepCopy()
	pod.TypeMeta = metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"}
	return jsonReply(http.StatusOK, pod)
}

func (f *fakeAPI) requests() []apiRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]apiRequest(nil), f.reqs...)
}

func (f *fakeAPI) count() int { return len(f.requests()) }

// served is the response body bytes the API handed out.
func (f *fakeAPI) served() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, b := range f.bodies {
		n += b.read
	}
	return n
}

func (f *fakeAPI) assertClosed(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, b := range f.bodies {
		if !b.closed {
			t.Fatalf("response body %d left open", i+1)
		}
	}
}

type trackedBody struct {
	rc     io.ReadCloser
	read   int64
	closed bool
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.read += int64(n)
	return n, err
}

func (b *trackedBody) Close() error {
	b.closed = true
	return b.rc.Close()
}

// failTransport as a reply fails the round trip without a response.
var failTransport = &http.Response{}

func jsonReply(code int, v any) *http.Response {
	data, _ := json.Marshal(v)
	resp := textReply(code, string(data))
	resp.Header.Set("Content-Type", "application/json")
	return resp
}

func textReply(code int, body string) *http.Response {
	return streamReply(code, io.NopCloser(strings.NewReader(body)), int64(len(body)))
}

func streamReply(code int, body io.ReadCloser, length int64) *http.Response {
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Proto: "HTTP/1.1",
		ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"text/plain"}},
		Body: body, ContentLength: length}
}

// statusReply is an API error carrying a sensitive marker in its message.
func statusReply(code int, reason metav1.StatusReason) *http.Response {
	return jsonReply(code, &metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status: metav1.StatusFailure, Code: int32(code), Reason: reason,
		Message: "denied for " + rSentinel})
}

// endless yields one byte forever: a body that ignores LimitBytes.
type endless byte

func (e endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(e)
	}
	return len(p), nil
}

// failAfter returns data and then a transport failure mid-stream.
type failAfter struct{ data *strings.Reader }

func (f *failAfter) Read(p []byte) (int, error) {
	if f.data.Len() == 0 {
		return 0, errors.New("stream reset " + rSentinel)
	}
	return f.data.Read(p)
}

// logLine is a kubelet-timestamped record at T0+seconds.
func logLine(seconds int, record string) string {
	return rat(seconds).Format("2006-01-02T15:04:05.000000000Z07:00") + " " + record + "\n"
}
