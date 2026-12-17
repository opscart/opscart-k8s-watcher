package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/client-go/rest"
)

// A cluster's client is built once, at startup, so the API server address
// is fixed for the life of the process. Some clusters move that address
// while keeping their identity. A local cluster restarted behind a newly
// forwarded port is the common case: its tooling rewrites the address in
// kubeconfig, and every later request to the old address fails. Without
// following, the informers and the connectivity probe would retry the dead
// address forever and the cluster could never recover.
//
// kubeEndpoint follows such a move. After a request fails at the transport
// level, it re-resolves the cluster's kubeconfig entry, at most once per
// endpointRecheck. Only one kind of change is followed: the port of a
// verified HTTPS endpoint. The original and the new address must both be
// https with TLS verification on, the hostname and path must be unchanged,
// neither may carry URL credentials, a query or a fragment, and everything
// else about the connection must be identical: TLS settings, CA and client
// certificates, credentials. Any other change could move credentials to a
// different server or weaken transport security, so it is not followed and a
// dashboard restart applies it. Following never downgrades: the new port is
// verified for the same hostname, with the same trust roots.
//
// Following restores reachability only. Trust is still restored per resource
// kind by each kind's own successful WATCH (pkg/acquisition).
const endpointRecheck = 15 * time.Second

type kubeEndpoint struct {
	name    string
	reload  func() (*rest.Config, error)
	recheck time.Duration

	built    *url.URL // the address requests are addressed to
	identity connectionIdentity
	current  atomic.Pointer[url.URL]

	mu          sync.Mutex
	lastCheck   time.Time
	lastRefused string // the refused address, so each is logged once; never logged itself
}

// connectionIdentity is everything about a connection except its address.
type connectionIdentity struct {
	Path        string
	TLS         rest.TLSClientConfig
	Bearer      string
	BearerFile  string
	Username    string
	Password    string
	Impersonate rest.ImpersonationConfig
	Exec        any
	AuthPlugin  any
	HasProxy    bool
}

func identityOf(cfg *rest.Config, u *url.URL) connectionIdentity {
	return connectionIdentity{
		Path: u.Path, TLS: cfg.TLSClientConfig,
		Bearer: cfg.BearerToken, BearerFile: cfg.BearerTokenFile,
		Username: cfg.Username, Password: cfg.Password,
		Impersonate: cfg.Impersonate,
		Exec:        cfg.ExecProvider, AuthPlugin: cfg.AuthProvider,
		HasProxy: cfg.Proxy != nil,
	}
}

// followKubeconfig makes cfg's client follow port changes of its kubeconfig
// entry, re-resolved by reload. A config that is not a clean, verified HTTPS
// endpoint is left unchanged and never follows.
func followKubeconfig(name string, cfg *rest.Config, reload func() (*rest.Config, error)) {
	built, err := endpointURL(cfg)
	if err != nil || refusal(built, cfg) != "" {
		return
	}
	e := &kubeEndpoint{name: name, reload: reload, recheck: endpointRecheck,
		built: built, identity: identityOf(cfg, built)}
	e.current.Store(built)
	previous := cfg.WrapTransport
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if previous != nil {
			rt = previous(rt)
		}
		return &endpointTransport{base: rt, endpoint: e}
	}
}

func endpointURL(cfg *rest.Config) (*url.URL, error) {
	// The address as written, before client-go's defaulting, so nothing in
	// it can be normalized away unseen.
	if raw, err := url.Parse(cfg.Host); err == nil && raw.Scheme != "" && !clean(raw) {
		return nil, errors.New("endpoint carries URL credentials, a query or a fragment")
	}
	base, _, err := rest.DefaultServerUrlFor(cfg)
	return base, err
}

func clean(u *url.URL) bool {
	return u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == ""
}

// refusal says why u, configured by cfg, may not be used for automatic
// following, or "" when it may. The reasons name no value.
func refusal(u *url.URL, cfg *rest.Config) string {
	switch {
	case u.Scheme != "https":
		return "it is not HTTPS"
	case cfg.Insecure:
		return "TLS verification is disabled"
	case !clean(u):
		return "it carries URL credentials, a query or a fragment"
	}
	return ""
}

// check re-resolves kubeconfig once the recheck interval has passed and
// switches to a moved address whose identity is unchanged.
func (e *kubeEndpoint) check() {
	if !e.mu.TryLock() {
		return // another request is already checking
	}
	defer e.mu.Unlock()
	if time.Since(e.lastCheck) < e.recheck {
		return
	}
	e.lastCheck = time.Now()
	cfg, err := e.reload()
	if err != nil {
		return // kubeconfig unreadable now: keep the current address
	}
	next, err := endpointURL(cfg)
	if err != nil {
		e.refuse(cfg.Host, "its address is not a clean URL")
		return
	}
	if cur := e.current.Load(); next.Scheme == cur.Scheme && next.Host == cur.Host {
		return
	}
	if reason := e.followable(next, cfg); reason != "" {
		e.refuse(next.String(), reason)
		return
	}
	e.current.Store(next)
	log.Printf("[%s] kubeconfig moved this cluster's API server to another port; following it", displayName(e.name))
}

// followable says why next may not replace the built address, or "" when it
// may: only the port of the same verified HTTPS endpoint may change.
func (e *kubeEndpoint) followable(next *url.URL, cfg *rest.Config) string {
	if reason := refusal(next, cfg); reason != "" {
		return reason
	}
	if !strings.EqualFold(next.Hostname(), e.built.Hostname()) {
		return "its hostname changed"
	}
	if !reflect.DeepEqual(identityOf(cfg, next), e.identity) {
		return "its connection identity changed"
	}
	return ""
}

// refuse logs a refused change once per distinct address. Neither the
// address nor any configuration value is logged.
func (e *kubeEndpoint) refuse(address, reason string) {
	if address == e.lastRefused {
		return
	}
	e.lastRefused = address
	log.Printf("[%s] kubeconfig changed this cluster's API server, but it is not followed because %s; restart the dashboard to apply it",
		displayName(e.name), reason)
}

type endpointTransport struct {
	base     http.RoundTripper
	endpoint *kubeEndpoint
}

func (t *endpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	e := t.endpoint
	if cur := e.current.Load(); cur != e.built && req.URL.Host == e.built.Host {
		moved := *req.URL
		moved.Scheme, moved.Host = cur.Scheme, cur.Host
		req = req.Clone(req.Context())
		req.URL, req.Host = &moved, ""
	}
	resp, err := t.base.RoundTrip(req)
	// Any transport-level failure may mean the address moved. A request its
	// caller canceled says nothing about the endpoint.
	if err != nil && req.Context().Err() == nil && !errors.Is(err, context.Canceled) {
		e.check()
	}
	return resp, err
}
