package main

import (
	"errors"
	"io"
	"net/http"

	"strings"
	"sync"
	"sync/atomic"
)

// The readiness transport is the admission and accounting boundary of one
// readiness reader's client. client-go applies rest.Config.WrapTransport
// inside its authentication wrappers and around the dashboard's own
// wrappers, so a request reaches this transport once per physical attempt:
// client-go retries and redirect hops each pass through it again.
//
// Before an attempt reaches the wire it must be the one request the reader
// is making (method, host, exact path and exact query), within that call's
// attempt allowance, and charged to the invocation's budget. Anything else
// is refused here and never reaches the dashboard's measuring transport,
// the endpoint follower or the network. Redirects are refused, not
// followed. Encoded bodies are refused. A response body is bounded before
// client-go can buffer it.
//
// Accounting boundary. One admitted RoundTrip is one charged attempt. Below
// this transport, net/http may itself resend a request on a reused
// connection that failed before any response, and HTTP/2 may retry a
// request refused by the server; those resends stay invisible to every
// RoundTripper wrapper and are not charged. They carry no response to this
// reader.
var (
	errReadinessRequest  = errors.New("readiness: request not admitted")
	errReadinessRedirect = errors.New("readiness: redirect refused")
	errReadinessEncoded  = errors.New("readiness: encoded response refused")
	errReadinessBody     = errors.New("readiness: response limit reached")
)

// readinessCall is the one request a reader is making.
type readinessCall struct {
	scheme, host, path, query string
	attempts                  int   // physical attempts left, retries included
	limit                     int64 // success body bytes the reader may consume
	body                      *boundedBody
}

// readinessGuard is shared by every transport client-go builds for one
// reader's client.
type readinessGuard struct {
	budget *readinessBudget

	mu        sync.Mutex
	call      *readinessCall
	installed int
}

func (g *readinessGuard) wrap(rt http.RoundTripper) http.RoundTripper {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.installed++
	// The budget transport charges each admitted attempt before the wire.
	return &readinessTransport{base: g.budget.wrap(rt), guard: g}
}

// ready reports whether the client's transport goes through the guard.
func (g *readinessGuard) ready() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.installed > 0 && g.budget != nil
}

func (g *readinessGuard) expect(c *readinessCall) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.call = c
}

func (g *readinessGuard) clear() { g.expect(nil) }

// admit accepts one attempt of the expected call.
func (g *readinessGuard) admit(req *http.Request) (*readinessCall, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := g.call
	u := req.URL
	if c == nil || c.attempts <= 0 || req.Method != http.MethodGet ||
		(req.Body != nil && req.Body != http.NoBody) || u == nil || u.User != nil ||
		u.Fragment != "" || u.Opaque != "" || u.ForceQuery || u.Scheme != c.scheme ||
		u.Host != c.host || (req.Host != "" && req.Host != c.host) ||
		u.EscapedPath() != c.path || u.RawQuery != c.query {
		return nil, false
	}
	c.attempts--
	return c, true
}

func (g *readinessGuard) record(c *readinessCall, b *boundedBody) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c.body = b
}

// consumed is the success body bytes the reader consumed for c.
func (g *readinessGuard) consumed(c *readinessCall) int64 {
	g.mu.Lock()
	b := c.body
	g.mu.Unlock()
	if b == nil {
		return 0
	}
	return b.n.Load()
}

type readinessTransport struct {
	base  http.RoundTripper
	guard *readinessGuard
}

func (t *readinessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	call, ok := t.guard.admit(req)
	if !ok {
		closeRequest(req)
		return nil, errReadinessRequest
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body == nil {
		resp.Body = http.NoBody
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, errReadinessRedirect
	}
	// net/http removes the header when it decodes transparently; a body
	// still encoded is refused rather than counted or classified as text.
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		_ = resp.Body.Close()
		return nil, errReadinessEncoded
	}
	// Keep the status and Retry-After, but never let client-go buffer
	// diagnostic bodies. Partial content is not a complete log or pod.
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		if resp.StatusCode < 400 {
			return nil, errReadinessBody
		}
		resp.Body = http.NoBody
		resp.ContentLength = 0
		resp.Header.Del("Content-Length")
		return resp, nil
	}
	body := &boundedBody{rc: resp.Body, left: call.limit}
	t.guard.record(call, body)
	resp.Body = body
	return resp, nil
}

func closeRequest(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// boundedBody never asks the underlying body for more than its limit, so
// client-go's buffering of a body stays within it. A read past the limit
// returns an error without another network read. Only the reading goroutine touches left; n may be
// read concurrently.
type boundedBody struct {
	rc   io.ReadCloser
	left int64

	n atomic.Int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errReadinessBody
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	b.n.Add(int64(n))
	return n, err
}

func (b *boundedBody) Close() error { return b.rc.Close() }
