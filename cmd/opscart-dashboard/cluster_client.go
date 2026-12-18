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

// kubeConfigResolver resolves a fresh rest.Config for a raw dashboard
// context. Each call returns a config no other client shares, so a caller may
// add its own transport wrappers without affecting any other client.
type kubeConfigResolver func(string) (*rest.Config, error)

// clients builds dashboard clients from the resolver's configs.
func (resolve kubeConfigResolver) clients() kubeClientFactory {
	return func(ctx string, counters *apiCounters) (kubernetes.Interface, error) {
		cfg, err := resolve(ctx)
		if err != nil {
			return nil, err
		}
		client, err := dashboardClient(cfg, counters)
		if err != nil {
			return nil, err
		}
		return client, nil
	}
}

func kubeClientWithCounters(ctx string, scanCounters *apiCounters) (*kubernetes.Clientset, error) {
	cfg, err := kubeConfigFor(ctx)
	if err != nil {
		return nil, err
	}
	return dashboardClient(cfg, scanCounters)
}

// kubeConfigFor resolves the default kubeconfig for ctx, following approved
// endpoint moves (kubeconfig_endpoint.go).
func kubeConfigFor(ctx string) (*rest.Config, error) {
	// In-cluster deployments have no context name and typically no
	// kubeconfig file at all — authenticate via the mounted ServiceAccount
	// instead of trying to resolve a named context.
	if ctx == "" {
		if cfg, err := rest.InClusterConfig(); err == nil {
			return cfg, nil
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
	return cfg, nil
}

func dashboardClient(cfg *rest.Config, scanCounters *apiCounters) (*kubernetes.Clientset, error) {
	configureDashboardClient(cfg, scanCounters)
	return kubernetes.NewForConfig(cfg)
}

// configureDashboardClient applies the dashboard's rate limits and request
// measurement to cfg.
func configureDashboardClient(cfg *rest.Config, scanCounters *apiCounters) {
	// Default client-go limits (QPS 5, Burst 10) cause multi-second scans and
	// skipped sub-scans ("context deadline exceeded") on large clusters.
	cfg.QPS = 50
	cfg.Burst = 100
	wrapKubernetesTransport(cfg, scanCounters)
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
