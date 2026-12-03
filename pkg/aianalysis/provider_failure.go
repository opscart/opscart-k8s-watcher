package aianalysis

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// ProviderFailure contains only application-controlled diagnostic fields.
// Never attach provider messages, credential-chain errors or response bodies.
type ProviderFailure struct {
	provider, mode, code, message string
	status                        int
}

func (e *ProviderFailure) Error() string {
	if e.status == 0 {
		return fmt.Sprintf("provider=%s auth_mode=%s code=%s", e.provider, e.mode, e.code)
	}
	return fmt.Sprintf("provider=%s auth_mode=%s HTTP status %d code=%s", e.provider, e.mode, e.status, e.code)
}

func (e *ProviderFailure) OperatorMessage() string { return e.message }

func (p *openAIProvider) authFailure(status int, body io.Reader) *ProviderFailure {
	e := &ProviderFailure{provider: p.providerName, mode: p.authMode, status: status, code: "credential_rejected"}
	if status == http.StatusForbidden {
		e.code = "access_denied"
		e.message = "AI provider denied access. Check project permissions for the requested model."
		if p.providerName == ProviderAzureFoundry {
			e.message = "Azure Foundry denied access. Check access to the resource and deployment, including its network restrictions."
		}
		return e
	}
	if p.providerName == ProviderOpenAI {
		e.message = "OpenAI rejected the API key. Verify OPSCART_AI_API_KEY and restart the dashboard after replacing it."
		var envelope struct{ Error struct{ Code string } }
		if body != nil && json.NewDecoder(io.LimitReader(body, 8192)).Decode(&envelope) == nil && envelope.Error.Code == "expired_secret_key" {
			e.code = "expired_secret_key"
			e.message = "Your OpenAI API key expired. Replace OPSCART_AI_API_KEY and restart the dashboard."
		}
		return e
	}
	prefix := "Azure Foundry rejected the credential. "
	if status == 0 {
		e.code = "token_acquisition_failed"
		prefix = "Could not acquire an Azure Foundry token. "
	}
	switch p.authMode {
	case AuthModeAzureCLI:
		e.message = prefix + "Verify the Azure CLI login and tenant used by the dashboard."
	case AuthModeWorkloadIdentity:
		e.message = prefix + "Verify the workload identity client, tenant and federated token configuration."
	default:
		e.message = prefix + "Verify that the API key belongs to the configured Foundry endpoint."
	}
	return e
}
