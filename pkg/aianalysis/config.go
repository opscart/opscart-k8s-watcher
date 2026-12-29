package aianalysis

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ProviderOpenAI       = "openai"
	ProviderAzureFoundry = "azure-foundry"

	AuthModeAPIKey           = "api-key"
	AuthModeWorkloadIdentity = "workload-identity"
	AuthModeAzureCLI         = "azure-cli"

	DefaultBaseURL = "https://api.openai.com/v1"
	DefaultTimeout = 30 * time.Second
)

// Config describes process-level AI provider configuration. APIKey is kept in
// memory only and must never be logged, rendered, or persisted.
type Config struct {
	AllowLoopbackHTTP bool // Local development only. Never applies to Azure Foundry.
	IncidentEvidence  bool
	LogTransmission   LogTransmission
	DisclosureMode    DisclosureMode
	Enabled           bool
	Provider          string
	AuthMode          string
	BaseURL           string
	Model             string
	APIKey            string
	Timeout           time.Duration
}

// LoadConfigFromEnv reads the environment-backed provider configuration.
func LoadConfigFromEnv() (Config, error) {
	config := Config{
		Provider: ProviderOpenAI,
		BaseURL:  DefaultBaseURL,
		Timeout:  DefaultTimeout,
	}

	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_ENABLED")); value != "" {
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPSCART_AI_ENABLED: %w", err)
		}
		config.Enabled = enabled
	}
	if !config.Enabled {
		return config, nil
	}
	var err error
	config.LogTransmission, err = ParseLogTransmission(os.Getenv("OPSCART_AI_LOG_TRANSMISSION"))
	if err != nil {
		return Config{}, err
	}
	config.DisclosureMode, err = ParseDisclosureMode(os.Getenv("OPSCART_AI_DISCLOSURE_MODE"))
	if err != nil {
		return Config{}, err
	}
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_ALLOW_LOOPBACK_HTTP")); value != "" {
		allow, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPSCART_AI_ALLOW_LOOPBACK_HTTP boolean")
		}
		config.AllowLoopbackHTTP = allow
	}
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_INCIDENT_EVIDENCE")); value != "" {
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPSCART_AI_INCIDENT_EVIDENCE: %w", err)
		}
		config.IncidentEvidence = enabled
	}
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_PROVIDER")); value != "" {
		config.Provider = strings.ToLower(value)
	}
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_AUTH_MODE")); value != "" {
		config.AuthMode = strings.ToLower(value)
	}
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_BASE_URL")); value != "" {
		config.BaseURL = value
	}
	config.Model = strings.TrimSpace(os.Getenv("OPSCART_AI_MODEL"))
	config.APIKey = strings.TrimSpace(os.Getenv("OPSCART_AI_API_KEY"))
	if value := strings.TrimSpace(os.Getenv("OPSCART_AI_TIMEOUT")); value != "" {
		timeout, err := time.ParseDuration(value)
		if err != nil {
			return Config{}, fmt.Errorf("invalid OPSCART_AI_TIMEOUT: %w", err)
		}
		config.Timeout = timeout
	}

	return config, nil
}
