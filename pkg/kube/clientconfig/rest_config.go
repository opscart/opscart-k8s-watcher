package clientconfig

import (
	"errors"
	"fmt"
	"net/http"

	"k8s.io/client-go/rest"
)

// ErrNotTokenAuth is returned by RESTConfig for auth types that keep using
// the pre-existing client construction path.
var ErrNotTokenAuth = errors.New("auth type does not use a token source")

// RESTConfig builds the client-go configuration for a token-based cluster:
// the explicit HTTPS endpoint, verification against the explicit CA (there
// is no insecure option), and a transport that obtains the bearer token
// from source on every request.
//
// The returned config carries no static credential. It sets no QPS/Burst
// and no counters: callers layer their own cfg.WrapTransport on top of it
// (chaining the one set here), exactly as the dashboard's existing
// transport wrapper does, so measuring transports observe the final
// request.
func (s Spec) RESTConfig(source TokenSource) (*rest.Config, error) {
	if !s.Auth.Type.TokenBased() {
		return nil, fmt.Errorf("cluster %q: %w", s.Name, ErrNotTokenAuth)
	}
	if source == nil {
		return nil, errors.New("token source is required")
	}
	if len(s.caPEM) == 0 {
		return nil, errors.New("cluster spec has not been validated by Parse")
	}
	u, err := parseServer(s.Server)
	if err != nil {
		return nil, err
	}
	origin := httpsOrigin(u)

	cfg := &rest.Config{
		Host:            s.Server,
		TLSClientConfig: rest.TLSClientConfig{CAData: append([]byte(nil), s.caPEM...)},
	}
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		return newTokenTransport(rt, origin, source)
	}
	return cfg, nil
}
