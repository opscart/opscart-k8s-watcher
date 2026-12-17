package main

import (
	"fmt"
	"net/http"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Kubernetes client construction for one cluster context. Behavior is
// unchanged from its previous home in server.go; it lives here so cluster
// authentication can evolve without growing server.go.

func kubeClientWithCounters(ctx string, scanCounters *apiCounters) (*kubernetes.Clientset, error) {
	// In-cluster deployments have no context name and typically no
	// kubeconfig file at all — authenticate via the mounted ServiceAccount
	// instead of trying to resolve a named context.
	if ctx == "" {
		if cfg, err := rest.InClusterConfig(); err == nil {
			return dashboardClient(cfg, scanCounters)
		}
	}

	load := func() (*rest.Config, error) {
		loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
		configOverrides := &clientcmd.ConfigOverrides{CurrentContext: ctx}
		return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, configOverrides).ClientConfig()
	}
	cfg, err := load()
	if err != nil {
		return nil, fmt.Errorf("loading kubeconfig for %q: %w", displayName(ctx), err)
	}
	followKubeconfig(ctx, cfg, load)
	return dashboardClient(cfg, scanCounters)
}

func dashboardClient(cfg *rest.Config, scanCounters *apiCounters) (*kubernetes.Clientset, error) {
	// Default client-go limits (QPS 5, Burst 10) cause multi-second scans and
	// skipped sub-scans ("context deadline exceeded") on large clusters.
	cfg.QPS = 50
	cfg.Burst = 100
	wrapKubernetesTransport(cfg, scanCounters)
	return kubernetes.NewForConfig(cfg)
}

func wrapKubernetesTransport(cfg *rest.Config, localCounters *apiCounters) {
	previous := cfg.WrapTransport
	cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if previous != nil {
			rt = previous(rt)
		}
		return &measuringTransport{base: rt, cumulative: processAPICounters, local: localCounters}
	}
}
