package azureauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
)

var _ clientconfig.TokenSource = (*Source)(nil)

type credentialFunc func(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error)

func (f credentialFunc) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return f(ctx, opts)
}

func TestTokenUsesAKSScopeAndCurrentCredential(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var value string
	source := Source{credentialFunc(func(got context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
		if got != ctx || len(opts.Scopes) != 1 || opts.Scopes[0] != "6dae42f8-4368-4678-94ff-3960e28e3630/.default" {
			t.Fatal("unexpected context or scope")
		}
		return azcore.AccessToken{Token: value}, nil
	})}
	for _, want := range []string{"first", "renewed"} {
		value = want
		got, err := source.Token(ctx)
		if err != nil || got != want {
			t.Fatal("expected the current credential")
		}
	}
}

func TestTokenFailure(t *testing.T) {
	for _, cause := range []error{nil, errors.New("private diagnostic value")} {
		source := Source{credentialFunc(func(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
			return azcore.AccessToken{}, cause
		})}
		got, err := source.Token(context.Background())
		if got != "" || err == nil || err.Error() != "could not acquire AKS workload identity token" {
			t.Fatal("expected a sanitized failure")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := source.Token(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal("expected cancellation")
		}
	}
}

// setIdentityEnvironment sets the variables the workload identity webhook
// injects. Values are synthetic; nothing here reaches a network. An empty
// argument leaves the variable unset: the SDK distinguishes unset (a pod the
// webhook did not mutate) from set-but-empty, and only the former fails at
// construction.
func setIdentityEnvironment(t *testing.T, clientID, tenantID, tokenFile string) {
	t.Helper()
	for name, value := range map[string]string{
		"AZURE_CLIENT_ID": clientID, "AZURE_TENANT_ID": tenantID, "AZURE_FEDERATED_TOKEN_FILE": tokenFile,
	} {
		t.Setenv(name, "restored-by-cleanup") // registers restoration of the original value
		if value == "" {
			os.Unsetenv(name)
		} else {
			os.Setenv(name, value)
		}
	}
	t.Setenv("AZURE_AUTHORITY_HOST", "")
}

// A pod without the workload identity injection (label, annotation or
// webhook missing) cannot initialize; the error must say so without echoing
// any environment detail.
func TestNewFailsWithoutInjectedIdentity(t *testing.T) {
	synthetic := filepath.Join(t.TempDir(), "federated-token")
	for _, tt := range []struct {
		name                          string
		clientID, tenantID, tokenFile string
	}{
		{"nothing injected", "", "", ""},
		{"missing client ID", "", "00000000-0000-0000-0000-000000000002", synthetic},
		{"missing tenant ID", "00000000-0000-0000-0000-000000000001", "", synthetic},
		{"missing token file", "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setIdentityEnvironment(t, tt.clientID, tt.tenantID, tt.tokenFile)

			source, err := New()

			if source != nil || err == nil {
				t.Fatalf("New() = %v, %v; want an initialization failure", source, err)
			}
			if err.Error() != "could not initialize AKS workload identity" {
				t.Fatalf("error %q is not the sanitized message", err)
			}
		})
	}
}

// With synthetic injected values construction succeeds locally (the SDK does
// no network work until a token is requested). Requesting a token with an
// unreadable federated token file then fails locally too, again sanitized —
// and without leaking the file path.
func TestNewSucceedsLocallyAndTokenFailureIsSanitized(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent-federated-token")
	setIdentityEnvironment(t, "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", missing)

	source, err := New()
	if err != nil || source == nil {
		t.Fatalf("New() with injected identity = %v, %v", source, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	token, err := source.Token(ctx)
	if token != "" || err == nil {
		t.Fatalf("Token() = %q, %v; want a failure for an unreadable federated token", token, err)
	}
	if err.Error() != "could not acquire AKS workload identity token" || strings.Contains(err.Error(), "absent-federated-token") {
		t.Fatalf("error %q is not sanitized", err)
	}
}
