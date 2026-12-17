package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"reflect"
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
// endpointRecheck. If only the address changed, later requests go to the
// new one. Everything else must be identical: TLS settings, CA and client
// certificates, credentials and the URL path. Otherwise the change is not
// followed, because a client built for one identity must never send its
// credentials to another; a dashboard restart applies it. TLS verification
// is unchanged: the new address is verified as the request's host, with the
// same trust roots.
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
	lastRefused connectionIdentity // logged once per distinct refused change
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

// followKubeconfig makes cfg's client follow address changes of its
// kubeconfig entry, re-resolved by reload. A config whose address cannot be
// parsed is left unchanged.
func followKubeconfig(name string, cfg *rest.Config, reload func() (*rest.Config, error)) {
	built, err := endpointURL(cfg)
	if err != nil {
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
	base, _, err := rest.DefaultServerUrlFor(cfg)
	return base, err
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
	if err != nil || next.Host == e.current.Load().Host && next.Scheme == e.current.Load().Scheme {
		return
	}
	if id := identityOf(cfg, next); !reflect.DeepEqual(id, e.identity) {
		if !reflect.DeepEqual(id, e.lastRefused) {
			e.lastRefused = id
			log.Printf("[%s] kubeconfig changed this cluster's connection settings, not only its address; restart the dashboard to apply them",
				displayName(e.name))
		}
		return
	}
	e.current.Store(next)
	log.Printf("[%s] kubeconfig moved this cluster's API server address; following it", displayName(e.name))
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
