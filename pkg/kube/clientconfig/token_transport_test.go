package clientconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTransport(t *testing.T, srv *apiRecorder, src TokenSource) *http.Client {
	t.Helper()
	tr, err := NewTokenTransport(srv.Client().Transport, srv.URL, src)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: tr}
}

func get(t *testing.T, c *http.Client, ctx context.Context, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.Do(req)
}

func TestNewTokenTransportValidatesEndpoint(t *testing.T) {
	if _, err := NewTokenTransport(nil, "http://cluster-a.example.invalid", staticSource("x")); err == nil {
		t.Error("http endpoint must be rejected")
	}
	if _, err := NewTokenTransport(nil, "https://cluster-a.example.invalid", nil); err == nil {
		t.Error("nil token source must be rejected")
	}
}

func TestTokenTransportAttachesBearerWithoutMutatingRequest(t *testing.T) {
	srv := newAPIRecorder(t)
	c := newTransport(t, srv, staticSource(secretToken))
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/namespaces", nil)

	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got := srv.received(); len(got) != 1 || got[0] != "Bearer "+secretToken {
		t.Fatalf("server saw %v, want one bearer request", got)
	}
	if req.Header.Get("Authorization") != "" {
		t.Error("caller's request was mutated")
	}
}

func TestTokenTransportOverridesCallerAuthorization(t *testing.T) {
	srv := newAPIRecorder(t)
	c := newTransport(t, srv, staticSource("fresh"))
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("Authorization", "Bearer stale")

	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := srv.received(); got[0] != "Bearer fresh" {
		t.Fatalf("server saw %q, want the source's token", got[0])
	}
	if req.Header.Get("Authorization") != "Bearer stale" {
		t.Error("caller's header was altered")
	}
}

func TestTokenTransportPicksUpRotatedCredentialOnNextRequest(t *testing.T) {
	srv := newAPIRecorder(t)
	src := &fakeSource{fn: func(_ context.Context, n int64) (string, error) {
		return fmt.Sprintf("token-%d", n), nil
	}}
	c := newTransport(t, srv, src)

	for i := 0; i < 3; i++ {
		resp, err := get(t, c, context.Background(), srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	got := srv.received()
	for i, want := range []string{"Bearer token-1", "Bearer token-2", "Bearer token-3"} {
		if got[i] != want {
			t.Errorf("request %d Authorization = %q, want %q", i, got[i], want)
		}
	}
}

func TestTokenTransportConcurrentRequests(t *testing.T) {
	srv := newAPIRecorder(t)
	src := &fakeSource{fn: func(_ context.Context, n int64) (string, error) {
		return fmt.Sprintf("token-%d", n), nil
	}}
	c := newTransport(t, srv, src)

	const workers, perWorker = 16, 10
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				resp, err := get(t, c, context.Background(), srv.URL)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()

	if src.calls.Load() != workers*perWorker {
		t.Errorf("token source calls = %d, want %d (one per request)", src.calls.Load(), workers*perWorker)
	}
	seen := map[string]bool{}
	for _, a := range srv.received() {
		if seen[a] {
			t.Fatalf("token %q was reused; each request must carry the token it obtained", a)
		}
		seen[a] = true
	}
}

func TestTokenTransportAuthenticationFailureSendsNothingAndHidesCause(t *testing.T) {
	srv := newAPIRecorder(t)
	cause := fmt.Errorf("exchange failed for assertion %s", secretToken)
	src := &fakeSource{fn: func(context.Context, int64) (string, error) { return "", cause }}
	c := newTransport(t, srv, src)

	_, err := get(t, c, context.Background(), srv.URL)

	if !errors.Is(err, ErrCredentialUnavailable) {
		t.Fatalf("err = %v, want ErrCredentialUnavailable", err)
	}
	if !errors.Is(err, cause) {
		t.Error("cause should stay reachable via errors.Is for classification")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Errorf("error leaks credential material: %q", err)
	}
	if n := len(srv.received()); n != 0 {
		t.Errorf("server received %d requests, want 0", n)
	}
}

func TestTokenTransportRejectsEmptyToken(t *testing.T) {
	srv := newAPIRecorder(t)
	c := newTransport(t, srv, staticSource("   "))
	if _, err := get(t, c, context.Background(), srv.URL); !errors.Is(err, ErrCredentialUnavailable) {
		t.Fatalf("err = %v, want ErrCredentialUnavailable", err)
	}
	if len(srv.received()) != 0 {
		t.Error("request must not be sent without a credential")
	}
}

func TestTokenTransportPropagatesCancellationAndDeadline(t *testing.T) {
	srv := newAPIRecorder(t)
	blocking := &fakeSource{fn: func(ctx context.Context, _ int64) (string, error) {
		<-ctx.Done()
		return "", fmt.Errorf("provider: %s: %w", secretToken, ctx.Err())
	}}
	c := newTransport(t, srv, blocking)

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(10 * time.Millisecond); cancel() }()
		_, err := get(t, c, ctx, srv.URL)
		if !errors.Is(err, context.Canceled) || errors.Is(err, ErrCredentialUnavailable) {
			t.Fatalf("err = %v, want plain context.Canceled", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Error("cancellation error leaks provider text")
		}
	})
	t.Run("deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err := get(t, c, ctx, srv.URL)
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrCredentialUnavailable) {
			t.Fatalf("err = %v, want plain DeadlineExceeded", err)
		}
	})
	if len(srv.received()) != 0 {
		t.Error("canceled requests must not reach the server")
	}
}

func TestTokenTransportPassesContextToSourceAndBase(t *testing.T) {
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "marker")
	var sourceSaw, baseSaw any
	src := &fakeSource{fn: func(c context.Context, _ int64) (string, error) {
		sourceSaw = c.Value(key{})
		return "t", nil
	}}
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		baseSaw = r.Context().Value(key{})
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	})
	tr, _ := NewTokenTransport(base, "https://cluster-a.example.invalid", src)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://cluster-a.example.invalid/x", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sourceSaw != "marker" || baseSaw != "marker" {
		t.Errorf("context not preserved: source=%v base=%v", sourceSaw, baseSaw)
	}
}

func TestTokenTransportCredentialIsolationAcrossOrigins(t *testing.T) {
	home, other := newAPIRecorder(t), newAPIRecorder(t)
	src := staticSource(secretToken)
	c := newTransport(t, home, src)

	t.Run("different host and port", func(t *testing.T) {
		_, err := get(t, c, context.Background(), other.URL)
		if !errors.Is(err, ErrOriginMismatch) {
			t.Fatalf("err = %v, want ErrOriginMismatch", err)
		}
	})
	t.Run("plain http to same host", func(t *testing.T) {
		_, err := get(t, c, context.Background(), strings.Replace(home.URL, "https://", "http://", 1))
		if !errors.Is(err, ErrInsecureEndpoint) {
			t.Fatalf("err = %v, want ErrInsecureEndpoint", err)
		}
	})
	t.Run("redirect to another origin", func(t *testing.T) {
		redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusFound)
		}))
		defer redirector.Close()
		tr, _ := NewTokenTransport(redirector.Client().Transport, redirector.URL, src)
		_, err := (&http.Client{Transport: tr}).Get(redirector.URL)
		if !errors.Is(err, ErrOriginMismatch) {
			t.Fatalf("err = %v, want ErrOriginMismatch on the redirect hop", err)
		}
	})

	if n := src.calls.Load(); n != 1 {
		t.Errorf("token requested %d times; only the redirector's first hop may request one", n)
	}
	if len(home.received())+len(other.received()) != 0 {
		t.Error("no request or credential may reach either server")
	}
}

func TestHTTPSOriginNormalization(t *testing.T) {
	tests := []struct {
		a, b string
		same bool
	}{
		{"https://Cluster-A.example.invalid", "https://cluster-a.example.invalid:443", true},
		{"https://cluster-a.example.invalid:6443", "https://cluster-a.example.invalid", false},
		{"https://cluster-a.example.invalid", "https://cluster-a.example.invalid.", false},
		{"https://cluster-a.example.invalid", "https://cluster-b.example.invalid", false},
	}
	for _, tt := range tests {
		a, _ := parseServer(tt.a)
		b, _ := parseServer(tt.b)
		if got := httpsOrigin(a) == httpsOrigin(b); got != tt.same {
			t.Errorf("origin(%s)==origin(%s) = %v, want %v", tt.a, tt.b, got, tt.same)
		}
	}
}

func TestTokenTransportNeverLeaksCredentialInErrors(t *testing.T) {
	failing := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic network failure")
	})
	tr, _ := NewTokenTransport(failing, "https://cluster-a.example.invalid", staticSource(secretToken))
	req, _ := http.NewRequest(http.MethodGet, "https://cluster-a.example.invalid/x", nil)

	_, err := tr.RoundTrip(req)
	if err == nil || strings.Contains(err.Error(), secretToken) {
		t.Fatalf("err = %v; must fail without exposing the token", err)
	}
	if s := fmt.Sprintf("%v %+v %#v", tr, tr, tr); strings.Contains(s, secretToken) {
		t.Error("formatting the transport exposes a credential")
	}
}

func TestTokenTransportClosesRequestBodyOnFailure(t *testing.T) {
	body := &closeTracker{Reader: strings.NewReader("payload")}
	tr, _ := NewTokenTransport(nil, "https://cluster-a.example.invalid", staticSource("t"))
	req, _ := http.NewRequest(http.MethodPost, "https://other.example.invalid/x", body)
	if _, err := tr.RoundTrip(req); !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("err = %v", err)
	}
	if !body.closed {
		t.Error("RoundTripper contract: request body must be closed on error")
	}
}

type closeTracker struct {
	io.Reader
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestTokenTransportExposesWrappedTransport(t *testing.T) {
	base := roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
	tr, _ := NewTokenTransport(base, "https://cluster-a.example.invalid", staticSource("t"))
	w, ok := tr.(interface{ WrappedRoundTripper() http.RoundTripper })
	if !ok || w.WrappedRoundTripper() == nil {
		t.Fatal("transport must expose WrappedRoundTripper for client-go")
	}
}

func TestTokenTransportBoundsStalledCredentialAcquisition(t *testing.T) {
	srv := newAPIRecorder(t)
	stalled := &fakeSource{fn: func(ctx context.Context, _ int64) (string, error) {
		<-ctx.Done() // a token endpoint that never answers
		return "", ctx.Err()
	}}
	tr := newTokenTransport(srv.Client().Transport, httpsOrigin(mustServer(t, srv.URL)), stalled)
	tr.timeout = 30 * time.Millisecond
	c := &http.Client{Transport: tr}

	start := time.Now()
	_, err := get(t, c, context.Background(), srv.URL)

	if !errors.Is(err, ErrCredentialUnavailable) {
		t.Fatalf("err = %v, want ErrCredentialUnavailable after the bound", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("stalled acquisition was not bounded")
	}
	if len(srv.received()) != 0 {
		t.Error("request must not be sent without a credential")
	}
}

func TestTokenTransportKeepsShorterCallerDeadline(t *testing.T) {
	srv := newAPIRecorder(t)
	stalled := &fakeSource{fn: func(ctx context.Context, _ int64) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}}
	tr := newTokenTransport(srv.Client().Transport, httpsOrigin(mustServer(t, srv.URL)), stalled)
	tr.timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	_, err := get(t, &http.Client{Transport: tr}, ctx, srv.URL)

	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrCredentialUnavailable) {
		t.Fatalf("err = %v, want the caller's own DeadlineExceeded", err)
	}
}

func mustServer(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := parseServer(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
