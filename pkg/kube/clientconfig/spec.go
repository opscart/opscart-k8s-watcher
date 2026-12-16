// Package clientconfig defines the declarative per-cluster configuration
// contract and the cloud-independent pieces needed to authenticate to a
// remote Kubernetes API server with renewable, short-lived credentials.
//
// It deliberately knows nothing about any cloud SDK: a cloud-specific
// package supplies a TokenSource, and this package turns it into a
// rest.Config whose transport attaches a fresh bearer token to every
// request, so client-go clients and informers never need to be rebuilt when
// a credential rotates.
//
// Legacy in-cluster and kubeconfig behavior is not implemented here; Specs
// of those types only declare which existing mechanism a cluster uses.
package clientconfig

// AuthType selects exactly one way of authenticating to a cluster. There is
// no automatic detection and no fallback between types.
type AuthType string

const (
	// AuthInCluster uses the pod's own service account.
	AuthInCluster AuthType = "in-cluster"
	// AuthKubeconfig uses a named context from the standard kubeconfig
	// search path.
	AuthKubeconfig AuthType = "kubeconfig"
	// AuthAzureWorkloadIdentity uses short-lived bearer tokens obtained
	// from a TokenSource against an explicitly configured HTTPS endpoint
	// and trusted CA. The Azure implementation lives outside this package.
	AuthAzureWorkloadIdentity AuthType = "azure-workload-identity"
)

// Config is the top-level declarative cluster configuration.
type Config struct {
	Clusters []Spec `yaml:"clusters"`
}

// Spec declares one cluster. Which fields are allowed depends on Auth.Type;
// Parse rejects combinations that do not belong together.
type Spec struct {
	// Name is the stable cluster identifier. It is lower-case and
	// URL-safe because it is used as a ?cluster= value.
	Name string `yaml:"name"`
	// Server is the HTTPS Kubernetes API endpoint (token-based auth only).
	Server string `yaml:"server,omitempty"`
	// CAFile is the absolute path of the PEM CA bundle that must verify
	// Server's certificate (token-based auth only). There is no option to
	// skip verification.
	CAFile string   `yaml:"caFile,omitempty"`
	Auth   AuthSpec `yaml:"auth"`

	// caPEM is CAFile's content, read and validated once by Parse.
	caPEM []byte
}

// AuthSpec selects and parameterizes the authentication type.
type AuthSpec struct {
	Type AuthType `yaml:"type"`
	// Context is the kubeconfig context name (AuthKubeconfig only).
	Context string `yaml:"context,omitempty"`
}

// TokenBased reports whether the type authenticates with bearer tokens from
// a TokenSource, as opposed to a pre-existing client construction path.
func (t AuthType) TokenBased() bool {
	return t == AuthAzureWorkloadIdentity
}
