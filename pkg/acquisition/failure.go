package acquisition

import (
	"context"
	"errors"
	"net"
	"net/url"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// Failure is clusterstate.Failure, the sanitized category snapshots carry
// per resource kind. ClassifyFailure is its only source.
type Failure = clusterstate.Failure

const (
	FailureNone           = clusterstate.FailureNone
	FailureCredential     = clusterstate.FailureCredential
	FailureAuthentication = clusterstate.FailureAuthentication
	FailurePermission     = clusterstate.FailurePermission
	FailureUnreachable    = clusterstate.FailureUnreachable
	FailureUnknown        = clusterstate.FailureUnknown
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

// Failure reports the highest-priority category among the failing required
// kinds and lost API contact, or FailureNone when neither is failing. An
// auxiliary kind's failure appears only in its own KindHealth.
func (r *Runtime) Failure() Failure {
	r.healthMu.Lock()
	defer r.healthMu.Unlock()
	for _, want := range failurePriority {
		if r.contactFailure == want {
			return want
		}
		for kind, got := range r.degradedKinds {
			if got == want && !r.auxiliary[kind] {
				return want
			}
		}
	}
	return FailureNone
}
