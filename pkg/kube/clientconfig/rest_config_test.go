package clientconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func listNamespaces(c kubernetes.Interface) error {
	_, err := c.CoreV1().Namespaces().List(context.Background(), metav1.ListOptions{})
	return err
}

func TestRESTConfigTrustedServerSucceedsAndRotatesWithoutRebuild(t *testing.T) {
	srv := newAPIRecorder(t)
	src := &fakeSource{fn: func(_ context.Context, n int64) (string, error) {
		return fmt.Sprintf("rotating-%d", n), nil
	}}
	cfg, err := tokenSpec(t, srv.URL, srv.writeCAFile(t)).RESTConfig(src)
	if err != nil {
		t.Fatal(err)
	}
	client, err := kubernetes.NewForConfig(cfg) // built once, as informers hold it
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if err := listNamespaces(client); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	got := srv.received()
	if len(got) != 3 || got[0] == got[1] || got[1] == got[2] {
		t.Fatalf("server saw %v; want three distinct rotated tokens from one client", got)
	}
	if !strings.HasPrefix(got[0], "Bearer rotating-") {
		t.Errorf("Authorization = %q", got[0])
	}
}

func TestRESTConfigHasNoStaticCredentialAndVerifiesTLS(t *testing.T) {
	srv := newAPIRecorder(t)
	cfg, err := tokenSpec(t, srv.URL, srv.writeCAFile(t)).RESTConfig(staticSource(secretToken))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Insecure || cfg.BearerToken != "" || cfg.BearerTokenFile != "" || cfg.Username != "" || cfg.Password != "" ||
		cfg.ExecProvider != nil || cfg.AuthProvider != nil {
		t.Errorf("config must carry no static credential and must verify TLS: %+v", cfg)
	}
	if len(cfg.CAData) == 0 || cfg.CAFile != "" {
		t.Error("CA must be supplied as data read at validation time")
	}
}

func TestRESTConfigIncorrectCAFailsBeforeAnyCredentialIsSent(t *testing.T) {
	srv := newAPIRecorder(t)
	cfg, err := tokenSpec(t, srv.URL, writeUnrelatedCAFile(t)).RESTConfig(staticSource(secretToken))
	if err != nil {
		t.Fatal(err)
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	err = listNamespaces(client)

	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v, want a certificate verification failure", err)
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Errorf("error leaks credential: %q", err)
	}
	if n := len(srv.received()); n != 0 {
		t.Errorf("server received %d requests; the handshake must fail first", n)
	}
}

func TestRESTConfigAuthenticationFailureDoesNotLeak(t *testing.T) {
	srv := newAPIRecorder(t)
	src := &fakeSource{fn: func(context.Context, int64) (string, error) {
		return "", errors.New("assertion rejected: " + secretToken)
	}}
	cfg, _ := tokenSpec(t, srv.URL, srv.writeCAFile(t)).RESTConfig(src)
	client, _ := kubernetes.NewForConfig(cfg)

	err := listNamespaces(client)

	if !errors.Is(err, ErrCredentialUnavailable) {
		t.Fatalf("err = %v, want ErrCredentialUnavailable", err)
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Errorf("error leaks credential: %q", err)
	}
	if len(srv.received()) != 0 {
		t.Error("no request may be sent without a credential")
	}
}

// The dashboard layers a measuring transport over whatever WrapTransport
// the config already has. That outer layer must see every request —
// including ones the auth layer refuses — and the server must still see the
// credential the inner layer attached.
func TestRESTConfigComposesWithOuterTransportWrapper(t *testing.T) {
	srv := newAPIRecorder(t)
	cfg, err := tokenSpec(t, srv.URL, srv.writeCAFile(t)).RESTConfig(staticSource(secretToken))
	if err != nil {
		t.Fatal(err)
	}
	var observed, observedWithAuth, failures atomic.Int64
	previous := cfg.WrapTransport
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if previous != nil {
			rt = previous(rt)
		}
		return roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			observed.Add(1)
			if r.Header.Get("Authorization") != "" {
				observedWithAuth.Add(1) // outer layer must see the request before auth is attached
			}
			resp, err := rt.RoundTrip(r)
			if err != nil {
				failures.Add(1)
			}
			return resp, err
		})
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := listNamespaces(client); err != nil {
		t.Fatal(err)
	}
	if observed.Load() != 1 || observedWithAuth.Load() != 0 || failures.Load() != 0 {
		t.Errorf("outer wrapper observed=%d withAuth=%d failures=%d, want 1/0/0", observed.Load(), observedWithAuth.Load(), failures.Load())
	}
	if got := srv.received(); len(got) != 1 || got[0] != "Bearer "+secretToken {
		t.Errorf("server saw %v", got)
	}

	// Cross-origin request through the same config: refused by the inner
	// layer, yet still counted by the outer one.
	other := newAPIRecorder(t)
	rt, err := rest.TransportFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, other.URL, nil)
	if _, err := rt.RoundTrip(req); !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("err = %v, want ErrOriginMismatch", err)
	}
	if observed.Load() != 2 || failures.Load() != 1 {
		t.Errorf("outer wrapper observed=%d failures=%d, want 2/1", observed.Load(), failures.Load())
	}
	if len(other.received()) != 0 {
		t.Error("credential reached an unexpected origin")
	}
}

func TestRESTConfigRejectsUnsuitableInput(t *testing.T) {
	srv := newAPIRecorder(t)
	spec := tokenSpec(t, srv.URL, srv.writeCAFile(t))

	if _, err := spec.RESTConfig(nil); err == nil {
		t.Error("nil token source must be rejected")
	}
	for _, auth := range []AuthType{AuthInCluster, AuthKubeconfig} {
		other := Spec{Name: "x", Auth: AuthSpec{Type: auth, Context: "x"}}
		if _, err := other.RESTConfig(staticSource("t")); !errors.Is(err, ErrNotTokenAuth) {
			t.Errorf("%s: err = %v, want ErrNotTokenAuth", auth, err)
		}
	}
	unvalidated := Spec{Name: "x", Server: srv.URL, Auth: AuthSpec{Type: AuthAzureWorkloadIdentity}}
	if _, err := unvalidated.RESTConfig(staticSource("t")); err == nil {
		t.Error("a Spec that did not pass Parse must be rejected")
	}
}
