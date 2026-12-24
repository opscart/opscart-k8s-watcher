package aianalysis

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Reasons a decision is rejected. Each is fixed local text, used in the log
// line and to choose the operator message.
const (
	reasonMissing      = "missing or null"
	reasonEmpty        = "empty text"
	reasonLength       = "text exceeds limit"
	reasonType         = "wrong JSON type"
	reasonJSON         = "invalid JSON shape"
	reasonTruncated    = "truncated JSON"
	reasonUnknownField = "field outside the schema"
	reasonTrailing     = "data after the JSON object"
	reasonNoSources    = "no evidence IDs"
	reasonManySources  = "too many evidence IDs"
	reasonUnknownID    = "unknown evidence ID"
	reasonKind         = "unrecognized decision type"
	reasonConfidence   = "unrecognized confidence level"
	reasonEvidence     = "local diagnosis rejected the request evidence"
	reasonUnsafe       = "proposes a change, command or credential"
	reasonInvented     = "names something outside the evidence"
	reasonContradicts  = "states what the evidence does not show"
	reasonCause        = "claims a cause the evidence does not record"
	reasonDisplay      = "assembled result exceeds display contract"
)

var errLocalValidation = errors.New("local validation of the AI result failed")

// decisionFields are the decision's schema fields; any other name a decoder
// reports is provider-controlled and never repeated.
var decisionFields = map[string]string{
	"finding": "finding", "finding_sources": "evidence citations for the finding",
	"action_kind": "decision type", "action": "recommendation",
	"action_sources": "evidence citations for the recommendation", "verify": "verification step",
	"unresolved": "open question",
	"confidence": "confidence level",
}

// citer names the text whose evidence citations a sources field holds.
var citer = map[string]string{"finding_sources": "finding", "action_sources": "recommendation"}

// DecisionValidationError rejects an incident decision. It holds only local
// field names, fixed reasons and byte counts: never the rejected text. Local
// marks text that OpsCart's own diagnosis wrote, or a check of OpsCart's own.
type DecisionValidationError struct {
	field, reason string
	size, limit   int
	local         bool
}

func (e *DecisionValidationError) Error() string {
	detail := e.reason
	if e.reason == reasonLength {
		detail = fmt.Sprintf("%d bytes exceeds the %d-byte limit", e.size, e.limit)
	}
	return fmt.Sprintf("%s: %s: %s", e.Unwrap(), e.field, detail)
}

func (e *DecisionValidationError) Unwrap() error {
	if e.local {
		return errLocalValidation
	}
	return errInvalidStructuredResponse
}

func (e *DecisionValidationError) Kind() FailureKind {
	if e.local {
		return FailureLocal
	}
	return FailureInvalidOutput
}

// Responded is always true: a decision exists only in a provider response.
func (e *DecisionValidationError) Responded() bool { return true }

func (e *DecisionValidationError) OperatorMessage() string {
	const prefix = "The AI provider responded, but "
	name := decisionFields[e.field]
	if e.local {
		switch e.reason {
		case reasonLength, reasonEmpty:
			return prefix + "the " + name + " OpsCart wrote from its local diagnosis " + lengthProblem(e)
		case reasonEvidence:
			return prefix + "OpsCart's local diagnosis could not accept this request's evidence, so the result was not used."
		default:
			return prefix + "the assembled result exceeded OpsCart's display limits."
		}
	}
	switch e.reason {
	case reasonLength, reasonEmpty:
		return prefix + "its " + name + " " + lengthProblem(e)
	case reasonMissing:
		return prefix + "its " + name + " was missing."
	case reasonType:
		return prefix + "its " + name + " had the wrong data type."
	case reasonNoSources:
		return prefix + "its " + citer[e.field] + " cited no evidence."
	case reasonManySources:
		return prefix + fmt.Sprintf("its %s cited more than %d evidence items.", citer[e.field], maxEvidenceUsedItems)
	case reasonUnknownID:
		return prefix + "its " + citer[e.field] + " cited evidence that is not part of this request."
	case reasonKind, reasonConfidence:
		return prefix + "its " + name + " was not recognized."
	case reasonUnsafe:
		return prefix + "its " + name + " held a change, a command or text shaped like a credential, so the result was not used."
	case reasonInvented:
		return prefix + "its " + name + " named something that is not in the evidence, so the result was not used."
	case reasonContradicts:
		return prefix + "its " + name + " stated a condition the evidence does not show, so the result was not used."
	case reasonCause:
		return prefix + "its " + name + " claimed a cause the evidence does not establish, so the result was not used."
	case reasonTruncated:
		return prefix + "its structured output was cut off before it was complete."
	case reasonUnknownField:
		return prefix + "its structured output contained a field outside the expected schema."
	case reasonTrailing:
		return prefix + "its structured output contained extra data after the result."
	default:
		return prefix + "its structured output was not valid JSON of the expected shape."
	}
}

func lengthProblem(e *DecisionValidationError) string {
	if e.reason == reasonEmpty {
		return "was empty."
	}
	return fmt.Sprintf("exceeded the permitted length (%d bytes; the limit is %d).", e.size, e.limit)
}

func invalidDecision(field, reason string) error {
	return &DecisionValidationError{field: field, reason: reason}
}

func localFailure(field, reason string) error {
	return &DecisionValidationError{field: field, reason: reason, local: true}
}

// checkText bounds one decision text field. present is false for a field the
// provider omitted or sent as null; local marks text OpsCart wrote.
func checkText(field, value string, limit int, present, local bool) error {
	e := &DecisionValidationError{field: field, size: len(value), limit: limit, local: local}
	switch {
	case !present && !local:
		e.reason = reasonMissing
	case strings.TrimSpace(value) == "":
		e.reason = reasonEmpty
	case len(value) > limit:
		e.reason = reasonLength
	default:
		return nil
	}
	return e
}

// shapeError classifies a decode failure without repeating decoder text,
// which can quote provider output.
func shapeError(err error) error {
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return invalidDecision("response", reasonTruncated)
	case errors.As(err, &typeErr) && decisionFields[typeErr.Field] != "":
		return invalidDecision(typeErr.Field, reasonType)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return invalidDecision("response", reasonUnknownField)
	default:
		return invalidDecision("response", reasonJSON)
	}
}
