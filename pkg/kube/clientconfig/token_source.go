package clientconfig

import "context"

// TokenSource supplies the current bearer token for one cluster.
//
// Implementations own caching and renewal: Token is called for every
// outgoing request, so it must be cheap when the cached credential is still
// valid and must renew it before expiry. This package keeps no token cache
// of its own. Token must honor ctx, be safe for concurrent use, and must
// not include credential material in returned errors.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}
