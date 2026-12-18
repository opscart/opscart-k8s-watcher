package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/azureauth"
	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"github.com/spf13/cobra"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// dashboardClusters returns the configured cluster names and, for a
// --clusters-config file, the config resolver every client is built from.
func dashboardClusters(cmd *cobra.Command) ([]string, kubeConfigResolver, error) {
	if !cmd.Flags().Changed("clusters-config") {
		return parseClusterList(), nil, nil
	}
	if cmd.Flags().Changed("cluster") || cmd.Flags().Changed("clusters") {
		return nil, nil, errors.New("--clusters-config conflicts with --cluster and --clusters")
	}
	path, err := cmd.Flags().GetString("clusters-config")
	if err != nil {
		return nil, nil, err
	}
	cfg, err := clientconfig.Load(path)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(cfg.Clusters))
	specs := make(map[string]clientconfig.Spec, len(cfg.Clusters))
	for _, spec := range cfg.Clusters {
		names = append(names, spec.Name)
		specs[spec.Name] = spec
	}
	source := &sharedAKSCredential{}
	return names, configuredConfigs(specs, source.get), nil
}

// Initialize on first use so other authentication modes work independently.
// Only successful initialization is shared between cluster clients.
type sharedAKSCredential struct {
	mu     sync.Mutex
	source *azureauth.Source
}

func (c *sharedAKSCredential) get() (clientconfig.TokenSource, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source == nil {
		source, err := azureauth.New()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", clientconfig.ErrCredentialUnavailable, err)
		}
		c.source = source
	}
	return c.source, nil
}

func configuredClients(specs map[string]clientconfig.Spec, source func() (clientconfig.TokenSource, error)) kubeClientFactory {
	return configuredConfigs(specs, source).clients()
}

// configuredConfigs resolves a fresh rest.Config for a configured cluster
// alias, the same way for every client built from it.
func configuredConfigs(specs map[string]clientconfig.Spec, source func() (clientconfig.TokenSource, error)) kubeConfigResolver {
	return func(name string) (*rest.Config, error) {
		spec, ok := specs[name]
		if !ok {
			return nil, errors.New("unknown cluster")
		}
		var cfg *rest.Config
		var err error
		switch spec.Auth.Type {
		case clientconfig.AuthInCluster:
			cfg, err = rest.InClusterConfig()
		case clientconfig.AuthKubeconfig:
			load := func() (*rest.Config, error) {
				rules := clientcmd.NewDefaultClientConfigLoadingRules()
				raw, err := rules.Load()
				if err != nil {
					return nil, err
				}
				return clientcmd.NewNonInteractiveClientConfig(*raw, spec.Auth.Context, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
			}
			if cfg, err = load(); err == nil {
				followKubeconfig(name, cfg, load)
			}
		case clientconfig.AuthAzureWorkloadIdentity:
			tokenSource, sourceErr := source()
			if sourceErr != nil {
				return nil, sourceErr
			}
			cfg, err = spec.RESTConfig(tokenSource)
		default:
			return nil, errors.New("unsupported cluster authentication type")
		}
		if err != nil {
			return nil, err
		}
		return cfg, nil
	}
}

func (srv *server) requireConfiguredCluster(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()["cluster"]
		if len(values) > 0 {
			_, ok := srv.warRoomCluster(r)
			if len(values) != 1 || !ok {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeWarRoomAIError(w, http.StatusBadRequest, "unknown cluster")
				} else {
					http.Error(w, "unknown cluster", http.StatusBadRequest)
				}
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
