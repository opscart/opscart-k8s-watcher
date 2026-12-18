package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// The Kubernetes readiness reader implements readinessReader with one
// client-go client per invocation, built from the dashboard's own config
// source for the raw dashboard context: the same TLS, authentication,
// approved kubeconfig endpoint following, rate limits and request counters
// as every other dashboard client, plus the readiness transport. It makes
// exactly the requests the contract names: a GET of the pinned pod, a GET of
// its container's current log, and a GET of the pod again. It lists nothing
// and discovers nothing.
const (
	// readinessPodRetries is how many times client-go may resend a pod GET:
	// after a Retry-After response or a reset connection. Each resend is a
	// charged attempt.
	readinessPodRetries = 1
	// readinessPodBodyLimit bounds one pod GET's response. Stored objects
	// are far smaller.
	readinessPodBodyLimit int64 = 4 << 20
)

// readinessReaders opens readers on clients built from resolve. Opening
// makes no Kubernetes request: client-go connects and runs credential
// plugins only when a request is sent. It fails closed when no config
// resolves or the readiness transport is not installed.
func readinessReaders(resolve kubeConfigResolver, counters *apiCounters) readinessReaderFactory {
	if resolve == nil {
		return nil
	}
	return func(context string, budget *readinessBudget) (readinessReader, bool) {
		if budget == nil {
			return nil, false
		}
		resolved, err := resolve(context)
		if err != nil || resolved == nil {
			return nil, false
		}
		cfg := rest.CopyConfig(resolved)
		// Do not print response Warning headers or decompress before accounting.
		cfg.WarningHandler = rest.NoWarnings{}
		cfg.DisableCompression = true
		configureDashboardClient(cfg, counters)
		guard := &readinessGuard{budget: budget}
		previous := cfg.WrapTransport
		cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
			if previous != nil {
				rt = previous(rt)
			}
			return guard.wrap(rt)
		}
		client, err := kubernetes.NewForConfig(cfg)
		if err != nil || !guard.ready() {
			return nil, false
		}
		return &kubeReadinessReader{client: client, guard: guard}, true
	}
}

type kubeReadinessReader struct {
	client  kubernetes.Interface
	guard   *readinessGuard
	logRead bool // the one current log read was attempted
}

// livePod GETs the pod by exact namespace and name and projects it the way a
// scan does. Metadata that is not the requested pod fails the lookup.
func (r *kubeReadinessReader) livePod(ctx context.Context, namespace, name string) (livePod, liveOutcome) {
	if !validPodRef(namespace, name) {
		return livePod{}, liveFailed
	}
	req := r.client.CoreV1().RESTClient().Get().Namespace(namespace).Resource("pods").
		Name(name).MaxRetries(readinessPodRetries)
	if _, ok := r.expect(req, podPath(namespace, name), url.Values{}, 1+readinessPodRetries,
		readinessPodBodyLimit); !ok {
		return livePod{}, liveFailed
	}
	defer r.guard.clear()
	var pod corev1.Pod
	if err := req.Do(ctx).Into(&pod); err != nil {
		switch {
		case apierrors.IsNotFound(err):
			return livePod{}, liveNotFound
		case apierrors.IsForbidden(err):
			return livePod{}, liveDenied
		}
		return livePod{}, liveFailed
	}
	if pod.Namespace != namespace || pod.Name != name || pod.UID == "" {
		return livePod{}, liveFailed
	}
	containers, truncated := readinessContainers(&pod)
	if truncated {
		containers = nil // a partial list confirms no container
	}
	return livePod{uid: string(pod.UID), containers: containers}, liveFound
}

// currentLogOptions requests one container's current run: never the
// previous run, never followed, each line prefixed with its kubelet
// timestamp, at most limit bytes.
func currentLogOptions(container string, limit int64) *corev1.PodLogOptions {
	return &corev1.PodLogOptions{Container: container, Timestamps: true, LimitBytes: &limit}
}

// currentLog makes the reader's one log request and classifies the bounded
// response locally. client-go retries nothing, Retry-After included, and no
// previous run is read after a failure. The reader stops at maxBytes without
// asking for one more byte; a read that reaches it is truncated. A second
// call, even after a failure, makes no request.
func (r *kubeReadinessReader) currentLog(ctx context.Context, req currentLogRequest) currentLogResult {
	failed := currentLogResult{outcome: collectFailed}
	if r.logRead {
		return failed
	}
	r.logRead = true
	if req.maxBytes <= 0 || !validPodRef(req.namespace, req.pod) ||
		len(validation.IsDNS1123Label(req.container)) > 0 {
		return failed
	}
	lr := podLogRequest(r.client, req.namespace, req.pod, currentLogOptions(req.container, req.maxBytes)).
		MaxRetries(0)
	query := url.Values{"container": {req.container}, "limitBytes": {strconv.FormatInt(req.maxBytes, 10)},
		"timestamps": {"true"}}
	call, ok := r.expect(lr, podPath(req.namespace, req.pod)+"/log", query, 1, req.maxBytes)
	if !ok {
		return failed
	}
	body, err := lr.Stream(ctx)
	r.guard.clear()
	if err != nil {
		return currentLogResult{outcome: logFailure(ctx, err)}
	}
	defer body.Close()
	scan := classifyLogAt(io.LimitReader(body, req.maxBytes), req.attemptedAt)
	return logResult(ctx, scan, r.guard.consumed(call), req.maxBytes)
}

// logResult reports a read in the reader contract's terms. Bytes are the
// body bytes the transport delivered, counted on failure too.
func logResult(ctx context.Context, scan logScan, n, maxBytes int64) currentLogResult {
	switch {
	case scan.err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return currentLogResult{outcome: collectTimeout, bytes: n}
	case scan.err != nil || scan.bytes != n:
		return currentLogResult{outcome: collectFailed, bytes: n}
	case n == 0:
		return currentLogResult{outcome: collectEmpty}
	case n >= maxBytes:
		return currentLogResult{outcome: collectTruncated, bytes: n, signals: scan.signals, omitted: scan.omitted}
	}
	return currentLogResult{outcome: collectLines, bytes: n, signals: scan.signals, omitted: scan.omitted}
}

// logFailure maps a failed log request to a fixed outcome. Only the API's
// own Forbidden is a denial; no error text is kept.
func logFailure(ctx context.Context, err error) collectOutcome {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return collectTimeout
	case apierrors.IsForbidden(err):
		return collectDenied
	case errors.Is(err, errReadinessEncoded):
		return collectUnsupported
	}
	return collectFailed
}

// expect registers req as the reader's one call after checking that
// client-go built it for exactly the intended path and query.
func (r *kubeReadinessReader) expect(req *rest.Request, suffix string, query url.Values,
	attempts int, limit int64) (*readinessCall, bool) {
	u := req.URL()
	if u == nil || u.User != nil || u.Fragment != "" || !strings.HasSuffix(u.Path, suffix) ||
		u.Opaque != "" || u.ForceQuery || u.RawQuery != query.Encode() {
		return nil, false
	}
	c := &readinessCall{scheme: u.Scheme, host: u.Host, path: u.EscapedPath(), query: u.RawQuery, attempts: attempts, limit: limit}
	r.guard.expect(c)
	return c, true
}

func podPath(namespace, name string) string {
	return "/api/v1/namespaces/" + namespace + "/pods/" + name
}

func validPodRef(namespace, name string) bool {
	return len(validation.IsDNS1123Label(namespace)) == 0 && len(validation.IsDNS1123Subdomain(name)) == 0
}
