package aianalysis

import (
	"fmt"
	"net/http"
)

// FailureKind classifies why an analysis produced no result. Its values are
// the fixed reason codes the dashboard returns to the browser.
type FailureKind string

const (
	FailureAuthentication FailureKind = "provider_access_error"
	FailureTransport      FailureKind = "provider_transport_error"
	FailureHTTP           FailureKind = "provider_http_rejection"
	FailureRefusal        FailureKind = "provider_refusal"
	FailureIncomplete     FailureKind = "provider_incomplete"
	FailureInvalidOutput  FailureKind = "invalid_structured_output"
	FailureLocal          FailureKind = "local_validation_failure"
)

// Failure is a classified analysis failure. Every method returns only locally
// defined text: never a provider message, response body, credential or
// evidence value. Timeouts and cancellations are not Failures; they wrap
// context.DeadlineExceeded or context.Canceled.
type Failure interface {
	error
	Kind() FailureKind
	// Responded reports that the configured provider endpoint answered the
	// request with an HTTP response, so it was delivered.
	Responded() bool
	OperatorMessage() string
}

// ResponseFailure is a failed provider exchange other than an authentication
// failure or a rejected decision.
type ResponseFailure struct {
	kind      FailureKind
	status    int  // the HTTP status of a FailureHTTP
	responded bool // an HTTP response arrived
	message   string
}

func (e *ResponseFailure) Error() string {
	if e.status != 0 {
		return fmt.Sprintf("AI provider failure kind=%s HTTP status %d", e.kind, e.status)
	}
	return fmt.Sprintf("AI provider failure kind=%s: %s", e.kind, e.message)
}

func (e *ResponseFailure) Kind() FailureKind       { return e.kind }
func (e *ResponseFailure) Responded() bool         { return e.responded }
func (e *ResponseFailure) OperatorMessage() string { return e.message }

// Unwrap keeps errInvalidStructuredResponse matchable for invalid output.
func (e *ResponseFailure) Unwrap() error {
	if e.kind == FailureInvalidOutput {
		return errInvalidStructuredResponse
	}
	return nil
}

func responseFailure(kind FailureKind, message string) *ResponseFailure {
	return &ResponseFailure{kind: kind, responded: true, message: message}
}

var (
	errProviderUnreachable = &ResponseFailure{kind: FailureTransport,
		message: "OpsCart could not complete the connection to the AI provider."}
	errProviderBodyUnread = responseFailure(FailureTransport,
		"The AI provider began responding, but OpsCart could not read the complete response.")
	errProviderOversized = responseFailure(FailureInvalidOutput,
		"The AI provider responded, but the response exceeded OpsCart's size limit.")
	errProviderUnreadable = responseFailure(FailureInvalidOutput,
		"The AI provider responded, but the response was not in the expected format.")
	errProviderNoOutput = responseFailure(FailureInvalidOutput,
		"The AI provider responded without structured output.")
	errProviderRefused = responseFailure(FailureRefusal,
		"The AI provider responded, but declined to produce an analysis.")
	errProviderFailed = responseFailure(FailureIncomplete,
		"The AI provider responded, but reported that it could not complete the analysis.")
	errAnalysisShape = responseFailure(FailureInvalidOutput,
		"The AI provider responded, but its structured output did not match the expected format or limits.")
)

// httpFailure describes a non-success status from the provider endpoint. The
// status is the only provider-controlled value it carries.
func httpFailure(status int) *ResponseFailure {
	e := &ResponseFailure{kind: FailureHTTP, status: status, responded: true}
	switch {
	case status == http.StatusTooManyRequests:
		e.message = "The AI provider rejected the request because of a rate or quota limit (HTTP 429)."
	case status == http.StatusRequestEntityTooLarge:
		e.message = "The AI provider rejected the request as too large (HTTP 413)."
	case status >= 500:
		e.message = fmt.Sprintf("The AI provider reported a server error (HTTP %d).", status)
	case status >= 400:
		e.message = fmt.Sprintf("The AI provider rejected the request (HTTP %d).", status)
	default:
		e.message = fmt.Sprintf("The AI provider returned an unexpected HTTP status (%d).", status)
	}
	return e
}

// incompleteFailure describes a response whose generation stopped early. Only
// the provider's documented reasons are named.
func incompleteFailure(reason string) *ResponseFailure {
	message := "The AI provider responded, but its output was incomplete."
	switch reason {
	case "max_output_tokens":
		message = "The AI provider responded, but its output reached the output token limit before it was complete."
	case "content_filter":
		message = "The AI provider responded, but its content filter stopped the output before it was complete."
	}
	return responseFailure(FailureIncomplete, message)
}

func (e *ProviderFailure) Kind() FailureKind { return FailureAuthentication }

// Responded is false for a token that could not be acquired: nothing was sent.
func (e *ProviderFailure) Responded() bool { return e.status != 0 }
