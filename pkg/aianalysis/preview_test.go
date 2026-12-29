package aianalysis

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestProviderPreviewMatchesTransport(t *testing.T) {
	for _, tt := range []struct{ provider, url string }{
		{ProviderOpenAI, "https://api.openai.com/v1"},
		{ProviderOpenAI, "https://gateway.example.test/private-route"},
		{ProviderAzureFoundry, "https://example.openai.azure.com/openai/v1"},
	} {
		t.Run(tt.url, func(t *testing.T) {
			provider, err := NewAIProvider(Config{
				Enabled: true, Provider: tt.provider, AuthMode: AuthModeAPIKey,
				BaseURL: tt.url, Model: "fixture-model", APIKey: "fixture-key", Timeout: time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			p := provider.(*openAIProvider)
			var bodies []string
			p.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				bodies = append(bodies, string(b))
				return &http.Response{StatusCode: http.StatusBadRequest, Body: http.NoBody}, nil
			})
			req := syntheticRequest()
			req.Cluster = "[CLUSTER_EXAMPLE]"
			req.IncidentInvestigation = true
			d, err := PreviewRequest(provider, req)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(d)
			if err != nil || len(bodies) != 0 || strings.Contains(string(encoded), "private-route") || strings.Contains(string(encoded), "fixture-key") {
				t.Fatal("preview exposed transport configuration or made a request")
			}
			if _, err := provider.Analyze(t.Context(), req); err == nil || len(bodies) != 1 || bodies[0] != d.Body {
				t.Fatal("preview must match the transmitted JSON exactly")
			}
			p.endpoint += "/changed"
			other, err := PreviewRequest(provider, req)
			if err != nil || other.Destination != d.Destination || other.Body != d.Body || d == other {
				t.Fatal("a hidden route change must invalidate approval even for identical JSON")
			}
		})
	}
}
