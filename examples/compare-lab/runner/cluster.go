package main

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// labClusters are the only clusters the runner connects to.
var labClusters = []string{"opscart-nonprod", "opscart-prod-east", "opscart-prod-central"}

// comparedKinds must be current before a comparison means anything. Pods are
// read only for the image digest observation.
var comparedKinds = []clusterstate.ResourceKind{
	clusterstate.ResourceDeployments, clusterstate.ResourceStatefulSets, clusterstate.ResourceDaemonSets,
	clusterstate.ResourceHorizontalPodAutoscalers, clusterstate.ResourceNamespaces, clusterstate.ResourcePods,
}

// connect builds a client for a laboratory cluster from the laboratory
// kubeconfig. It never reads the default kubeconfig or the current context.
func connect(kubeconfig, cluster string) (kubernetes.Interface, error) {
	if !slices.Contains(labClusters, cluster) {
		return nil, fmt.Errorf("%q is not a laboratory cluster", cluster)
	}
	if kubeconfig == "" {
		return nil, fmt.Errorf("the laboratory kubeconfig is required")
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfig},
		&clientcmd.ConfigOverrides{CurrentContext: "kind-" + cluster},
	).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("%s: cannot load context kind-%s", cluster, cluster)
	}
	server, err := url.Parse(config.Host)
	if err != nil || !net.ParseIP(server.Hostname()).IsLoopback() {
		return nil, fmt.Errorf("%s: the API server is not on the loopback address", cluster)
	}
	return kubernetes.NewForConfig(config)
}

// synchronize starts one acquisition runtime and waits until every compared
// kind is current. It never marks evidence current itself.
func synchronize(ctx context.Context, cluster string, client kubernetes.Interface, timeout time.Duration) (*clusterstate.ClusterSnapshot, *acquisition.Runtime, error) {
	runtime := acquisition.NewRuntime(cluster, client)
	runtime.Start(ctx)
	deadline := time.Now().Add(timeout)
	for {
		snapshot := runtime.ClusterState().Latest()
		var waiting []clusterstate.ResourceKind
		for _, kind := range comparedKinds {
			if snapshot == nil || !snapshot.KindHealth(kind).Current() {
				waiting = append(waiting, kind)
			}
		}
		if len(waiting) == 0 {
			return snapshot, runtime, nil
		}
		if time.Now().After(deadline) {
			runtime.Stop()
			return nil, nil, fmt.Errorf("%s: not current after %s: %v", cluster, timeout, waiting)
		}
		select {
		case <-ctx.Done():
			runtime.Stop()
			return nil, nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
