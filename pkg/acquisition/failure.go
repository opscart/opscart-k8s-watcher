package acquisition

import (
	"context"
	"errors"
	"net"
	"net/url"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Failure is a sanitized diagnostic category for why a cluster's acquisition
// is failing. Raw errors can carry endpoints, identities or provider text,
// so they are classified at the source and never stored or displayed.
type Failure string

const (
	FailureNone           Failure = ""
	FailureCredential     Failure = "credential-unavailable"
	FailureAuthentication Failure = "authentication-failed"
	FailurePermission     Failure = "permission-denied"
	FailureUnreachable    Failure = "unreachable"
	FailureUnknown        Failure = "unknown"
)

// failurePriority orders categories when several kinds fail for different
// reasons: the cause closest to the root (no credential at all) is reported
// first.
var failurePriority = []Failure{FailureCredential, FailureAuthentication, FailurePermission, FailureUnreachable, FailureUnknown}

// ClassifyFailure maps an acquisition or client error to a category.
func ClassifyFailure(err error) Failure {
	var netErr net.Error
	var urlErr *url.Error
	switch {
	case err == nil:
		return FailureNone
	case errors.Is(err, clientconfig.ErrCredentialUnavailable):
		return FailureCredential
	case apierrors.IsUnauthorized(err):
		return FailureAuthentication
	case apierrors.IsForbidden(err):
		return FailurePermission
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr), errors.As(err, &urlErr):
		return FailureUnreachable
	default:
		return FailureUnknown
	}
}

// Failure reports the highest-priority category among the failing kinds and
// lost API contact, or FailureNone when neither is failing.
func (r *Runtime) Failure() Failure {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	for _, want := range failurePriority {
		if r.contactFailure == want {
			return want
		}
		for _, got := range r.degradedKinds {
			if got == want {
				return want
			}
		}
	}
	return FailureNone
}
