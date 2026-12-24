package aianalysis

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSafeProviderFailure(t *testing.T) {
	for _, tc := range []struct {
		provider, mode string
		status         int
		code, want     string
	}{
		{ProviderOpenAI, AuthModeAPIKey, 401, "expired_secret_key", "expired"},
		{ProviderOpenAI, AuthModeAPIKey, 401, "private-data", "Verify OPSCART_AI_API_KEY"},
		{ProviderAzureFoundry, AuthModeAPIKey, 401, "expired_secret_key", "configured Foundry endpoint"},
		{ProviderAzureFoundry, AuthModeAzureCLI, 0, "", "Azure CLI login"},
		{ProviderAzureFoundry, AuthModeWorkloadIdentity, 0, "", "federated token"},
		{ProviderAzureFoundry, AuthModeAzureCLI, 403, "", "access to the resource"},
	} {
		p := openAIProvider{providerName: tc.provider, authMode: tc.mode}
		failure := p.authFailure(tc.status, strings.NewReader(`{"error":{"code":"`+tc.code+`","message":"private-data"}}`))
		if !strings.Contains(failure.OperatorMessage(), tc.want) || strings.Contains(failure.Error()+failure.OperatorMessage(), "private-data") {
			t.Fatalf("unexpected diagnostic: %s %s", failure, failure.OperatorMessage())
		}
		// A token that could not be acquired means nothing was sent.
		if failure.Kind() != FailureAuthentication || failure.Responded() != (tc.status != 0) {
			t.Fatalf("status %d: kind=%s responded=%v", tc.status, failure.Kind(), failure.Responded())
		}
	}
}

func TestExpiredOpenAIKeyFromResponsesEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":{"code":"expired_secret_key","message":"private-data"}}`)
	}))
	defer server.Close()

	_, err := mustProvider(t, server.URL, time.Second).Analyze(context.Background(), syntheticRequest())
	var failure *ProviderFailure
	if !errors.As(err, &failure) || failure.code != "expired_secret_key" {
		t.Fatalf("expected expired key diagnostic, got %v", err)
	}
	assertErrorDoesNotContain(t, err, "private-data", syntheticAPIKey)
}
