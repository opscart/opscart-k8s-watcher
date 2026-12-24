package main

import (
	"context"
	"errors"
	"log"
	"net/http"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// aiDeliveryResponded marks a failure after the provider endpoint answered:
// the request was delivered, whatever else went wrong.
const aiDeliveryResponded = "responded"

// aiFailure is what the browser is told about an analysis with no result.
type aiFailure struct {
	status   int
	reason   string
	message  string
	delivery string
}

// classifyAIFailure maps a failed analysis to its response. Only a typed
// failure's locally defined text crosses this boundary; any other error is
// reported generically, because its text may come from anywhere.
func classifyAIFailure(err error) aiFailure {
	var failure aianalysis.Failure
	switch {
	case errors.Is(err, errAILogTransmissionBlocked):
		return aiFailure{status: http.StatusForbidden, message: errAILogTransmissionBlocked.Error()}
	case errors.Is(err, context.Canceled):
		return aiFailure{status: http.StatusRequestTimeout, reason: aiReasonCanceled, message: "AI analysis was canceled"}
	case errors.Is(err, context.DeadlineExceeded):
		return aiFailure{status: http.StatusGatewayTimeout, reason: aiReasonTimeout, message: "AI analysis timed out"}
	case errors.As(err, &failure):
		f := aiFailure{status: http.StatusBadGateway, reason: string(failure.Kind()), message: failure.OperatorMessage()}
		if failure.Responded() {
			f.delivery = aiDeliveryResponded
		}
		return f
	default:
		return aiFailure{status: http.StatusBadGateway, reason: aiReasonProviderError, message: "AI analysis could not be generated"}
	}
}

// logAIFailure records the failure's fixed reason and, for a typed failure,
// its local diagnostic: field names, sizes, limits and statuses, never
// provider text or evidence.
func logAIFailure(cluster, operation string, f aiFailure, err error) {
	if f.reason == "" {
		return
	}
	var failure aianalysis.Failure
	if errors.As(err, &failure) {
		log.Printf("[%s] %s: failed reason=%s detail=%q", displayName(cluster), operation, f.reason, failure.Error())
		return
	}
	log.Printf("[%s] %s: failed reason=%s", displayName(cluster), operation, f.reason)
}
