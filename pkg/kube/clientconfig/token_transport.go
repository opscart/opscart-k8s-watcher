package clientconfig

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// tokenTimeout bounds one credential acquisition. Identity SDKs bound dialing
// and TLS handshakes but not a token endpoint that accepts the connection and
// never answers, which would otherwise stall the request — and an informer
// relist behind it — with no error to report. A shorter caller deadline or a
// cancellation still takes effect first, because the bound is derived from
// the request's own context.
const tokenTimeout = 30 * time.Second

var (
	// ErrInsecureEndpoint is returned for any non-HTTPS endpoint or request.
	ErrInsecureEndpoint = errors.New("credentials are only sent over https")
	// ErrOriginMismatch is returned when a request targets an origin other
	// than the cluster the transport was built for. No credential is
	// requested or sent in that case.
	ErrOriginMismatch = errors.New("request origin does not match the cluster endpoint; credential withheld")
	// ErrCredentialUnavailable wraps every failure to obtain a token.
	ErrCredentialUnavailable = errors.New("cluster credential unavailable")
)

// credentialError hides the TokenSource's own error text: a failing
// provider may echo request details, and the transport cannot know whether
// they are sensitive. The cause stays reachable through errors.Is/As for
// callers that need to classify it.
type credentialError struct{ cause error }

func (e *credentialError) Error() string        { return ErrCredentialUnavailable.Error() }
func (e *credentialError) Unwrap() error        { return e.cause }
func (e *credentialError) Is(target error) bool { return target == ErrCredentialUnavailable }

var errEmptyToken = errors.New("token source returned an empty token")

// NewTokenTransport returns a RoundTripper that attaches a bearer token
// from source to every request bound for server's origin, delegating the
// request itself to base (http.DefaultTransport when nil).
//
// The token is fetched per request, so credential rotation takes effect on
// the next request without rebuilding any client. Requests to any other
// origin, or over plain HTTP, fail before a token is even requested.
func NewTokenTransport(base http.RoundTripper, server string, source TokenSource) (http.RoundTripper, error) {
	u, err := parseServer(server)
	if err != nil {
		return nil, err
	}
	if source == nil {
		return nil, errors.New("token source is required")
	}
	return newTokenTransport(base, httpsOrigin(u), source), nil
}

func newTokenTransport(base http.RoundTripper, origin string, source TokenSource) *tokenTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &tokenTransport{base: base, origin: origin, source: source, timeout: tokenTimeout}
}

type tokenTransport struct {
	base    http.RoundTripper
	origin  string
	source  TokenSource
	timeout time.Duration
}

func (t *tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		return nil, failRequest(req, ErrInsecureEndpoint)
	}
	if httpsOrigin(req.URL) != t.origin {
		return nil, failRequest(req, ErrOriginMismatch)
	}

	ctx := req.Context()
	tokenCtx, cancel := context.WithTimeout(ctx, t.timeout)
	token, err := t.source.Token(tokenCtx)
	cancel()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, failRequest(req, ctxErr)
		}
		return nil, failRequest(req, &credentialError{cause: err})
	}
	if strings.TrimSpace(token) == "" {
		return nil, failRequest(req, &credentialError{cause: errEmptyToken})
	}

	// RoundTrip must not modify the caller's request.
	out := req.Clone(ctx)
	out.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(out)
}

// WrappedRoundTripper lets client-go's transport utilities see through this
// wrapper to the underlying transport.
func (t *tokenTransport) WrappedRoundTripper() http.RoundTripper { return t.base }

// failRequest closes the request body, as the RoundTripper contract
// requires on every error path, and returns err.
func failRequest(req *http.Request, err error) error {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return err
}

// httpsOrigin normalizes scheme, lower-cased host and explicit-or-default
// port, so "https://host" and "https://host:443" are one origin. It does
// not canonicalize further (for example trailing dots): ambiguity resolves
// toward rejection.
func httpsOrigin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return "https://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}
