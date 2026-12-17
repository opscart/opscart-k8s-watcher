package aianalysis

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// NewAIProvider creates the configured provider without making an external
// connection. A disabled configuration intentionally returns a nil provider.
func NewAIProvider(config Config) (AIProvider, error) {
	if !config.Enabled {
		return nil, nil
	}

	provider := strings.ToLower(strings.TrimSpace(config.Provider))
	if provider != ProviderOpenAI && provider != ProviderAzureFoundry {
		return nil, fmt.Errorf("unsupported AI provider %q", provider)
	}
	authMode := strings.ToLower(strings.TrimSpace(config.AuthMode))
	if authMode == "" && provider == ProviderOpenAI {
		authMode = AuthModeAPIKey
	}
	if authMode == "" {
		return nil, fmt.Errorf("AI provider authentication mode is required")
	}
	if provider == ProviderOpenAI && authMode != AuthModeAPIKey {
		return nil, fmt.Errorf("unsupported authentication mode %q for AI provider %q", authMode, provider)
	}
	if provider == ProviderAzureFoundry && authMode != AuthModeAPIKey && authMode != AuthModeWorkloadIdentity && authMode != AuthModeAzureCLI {
		return nil, fmt.Errorf("unsupported authentication mode %q for AI provider %q", authMode, provider)
	}
	if authMode == AuthModeAPIKey && strings.TrimSpace(config.APIKey) == "" {
		return nil, fmt.Errorf("AI provider credential is required")
	}
	if strings.TrimSpace(config.Model) == "" {
		return nil, fmt.Errorf("AI provider model is required")
	}
	if config.Timeout <= 0 {
		return nil, fmt.Errorf("AI provider timeout must be positive")
	}

	baseURL, err := providerBaseURL(config, provider)
	if err != nil {
		return nil, err
	}

	authenticator, err := newRequestAuthenticator(config, provider, authMode)
	if err != nil {
		return nil, err
	}

	config.Provider = provider
	config.AuthMode = authMode
	return newOpenAIProvider(config, baseURL, authenticator), nil
}

func validateAzureFoundryBaseURL(baseURL *url.URL) error {
	host := strings.ToLower(baseURL.Hostname())
	if baseURL.Scheme != "https" || baseURL.Port() != "" ||
		(!strings.HasSuffix(host, ".openai.azure.com") && !strings.HasSuffix(host, ".services.ai.azure.com")) ||
		strings.TrimRight(baseURL.EscapedPath(), "/") != "/openai/v1" {
		return fmt.Errorf("Azure Foundry base URL must be an HTTPS Azure OpenAI endpoint ending in /openai/v1")
	}
	return nil
}

// Validate before constructing credentials. Never include the configured URL
// or parser errors in diagnostics because either can contain secrets.
func providerBaseURL(config Config, provider string) (*url.URL, error) {
	raw := strings.TrimSpace(config.BaseURL)
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#") ||
		strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("AI provider base URL requires a host and no credentials, query or fragment")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("AI provider base URL has an invalid port")
		}
	}
	if provider == ProviderAzureFoundry {
		return u, validateAzureFoundryBaseURL(u)
	}
	if u.Scheme == "https" {
		return u, nil
	}
	// Require the exact numeric authority. No DNS, aliases, zones or implicit ports.
	if config.AllowLoopbackHTTP && u.Scheme == "http" && u.Port() != "" &&
		(u.Host == "127.0.0.1:"+u.Port() || u.Host == "[::1]:"+u.Port()) {
		return u, nil
	}
	return nil, fmt.Errorf("AI provider base URL requires HTTPS; local HTTP needs explicit loopback opt-in")
}
