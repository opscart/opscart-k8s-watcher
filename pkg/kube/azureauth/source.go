// Package azureauth provides a workload identity token source for managed AKS.
package azureauth

import (
	"context"
	"errors"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// Microsoft Entra server application for managed AKS in Azure public cloud.
const aksScope = "6dae42f8-4368-4678-94ff-3960e28e3630/.default"

// Source reuses the SDK credential and its token cache across requests.
type Source struct {
	credential azcore.TokenCredential
}

// New constructs the dashboard's AKS token source from the pod's federated identity.
func New() (*Source, error) {
	credential, err := azidentity.NewWorkloadIdentityCredential(nil)
	if err != nil {
		return nil, errors.New("could not initialize AKS workload identity")
	}
	return &Source{credential: credential}, nil
}

// Token implements clientconfig.TokenSource.
func (s *Source) Token(ctx context.Context) (string, error) {
	token, err := s.credential.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{aksScope}})
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || token.Token == "" {
		return "", errors.New("could not acquire AKS workload identity token")
	}
	return token.Token, nil
}
