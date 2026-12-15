package clientconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// secretToken is a synthetic credential used to prove it never leaks.
const secretToken = "synthetic-secret-token-value"

// fakeSource is a TokenSource whose behavior each test scripts. It performs
// no caching of its own, matching the TokenSource contract.
type fakeSource struct {
	calls atomic.Int64
	fn    func(ctx context.Context, call int64) (string, error)
}

func (f *fakeSource) Token(ctx context.Context) (string, error) {
	return f.fn(ctx, f.calls.Add(1))
}

func staticSource(token string) *fakeSource {
	return &fakeSource{fn: func(context.Context, int64) (string, error) { return token, nil }}
}

// apiRecorder is a TLS server that records the Authorization header of
// each request it receives.
type apiRecorder struct {
	*httptest.Server
	mu    sync.Mutex
	auths []string
}

func newAPIRecorder(t *testing.T) *apiRecorder {
	t.Helper()
	r := &apiRecorder{}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.auths = append(r.auths, req.Header.Get("Authorization"))
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"kind":"NamespaceList","apiVersion":"v1","items":[]}`))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *apiRecorder) received() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auths...)
}

func (r *apiRecorder) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.Certificate().Raw})
}

// writeCAFile stores r's certificate as a CA bundle file and returns its
// absolute path.
func (r *apiRecorder) writeCAFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, r.caPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// tokenSpec parses a valid token-based Spec for r, trusting caPath.
func tokenSpec(t *testing.T, server, caPath string) Spec {
	t.Helper()
	cfg, err := Parse([]byte("clusters:\n" +
		"  - name: development\n" +
		"    server: " + server + "\n" +
		"    caFile: " + caPath + "\n" +
		"    auth:\n      type: azure-workload-identity\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return cfg.Clusters[0]
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// writeUnrelatedCAFile stores a freshly generated self-signed CA that did
// not sign any test server. httptest servers all share one built-in
// certificate, so a second httptest server cannot stand in for "wrong CA".
func writeUnrelatedCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic-unrelated-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "unrelated-ca.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
