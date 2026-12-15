package azureauth

import (
	"context"
	"errors"
	"testing"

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
