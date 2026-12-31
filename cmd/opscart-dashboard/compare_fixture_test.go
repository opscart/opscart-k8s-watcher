package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/acquisition"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	compareCanaryRef = "CANARY-REFERENCE-4b1f"
	compareCanaryTgt = "CANARY-TARGET-9c2e"
	// Both are values the engine shows (it protects any text with "="), so the
	// page and the exports must
	// neutralize them.
	compareHostile = `<script>alert(1)</script>`
	compareFormula = "+SUM(1)"
)

var compareKindsRead = []clusterstate.ResourceKind{
	clusterstate.ResourceDeployments, clusterstate.ResourceStatefulSets, clusterstate.ResourceDaemonSets,
	clusterstate.ResourceHorizontalPodAutoscalers, clusterstate.ResourceNamespaces,
}

type compareCluster struct {
	runtime *acquisition.Runtime
	client  *fake.Clientset
}

func compareDeployment(namespace, name string, change func(*corev1.PodSpec)) *appsv1.Deployment {
	spec := corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "registry.example.test/shop/app:1.0.0"}}}
	if change != nil {
		change(&spec)
	}
	replicas := int32(0)
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec:       appsv1.DeploymentSpec{Replicas: &replicas, Template: corev1.PodTemplateSpec{Spec: spec}},
	}
}

func compareResources(namespaces []string, deployments ...*appsv1.Deployment) clusterstate.ClusterResources {
	resources := clusterstate.ClusterResources{
		Deployments: deployments, StatefulSets: []*appsv1.StatefulSet{}, DaemonSets: []*appsv1.DaemonSet{},
		Namespaces: []*corev1.Namespace{},
	}
	for _, name := range namespaces {
		resources.Namespaces = append(resources.Namespaces, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	return resources
}

func (c compareCluster) publish(resources clusterstate.ClusterResources) {
	state := c.runtime.ClusterState()
	state.Update(resources)
	for _, kind := range compareKindsRead {
		state.SetKindHealth(kind, clusterstate.AvailabilityCurrent, clusterstate.FailureNone)
	}
	state.Publish()
}

// compareServer serves the named clusters. Their state is real; nothing
// acquires it, so each test publishes what the clusters hold.
func compareServer(t *testing.T, names ...string) (*server, map[string]compareCluster) {
	t.Helper()
	t.Setenv("OPSCART_AUTH_USER", "review")
	t.Setenv("OPSCART_AUTH_PASS", "synthetic")
	srv, fx := newIncidentFixture(t, names...)
	clusters := map[string]compareCluster{}
	for _, name := range names {
		client := fake.NewSimpleClientset()
		cluster := compareCluster{runtime: acquisition.NewRuntime(name, client), client: client}
		srv.states[name] = &dashboardState{ctx: name, db: fx.db}
		srv.states[name].setRuntime(cluster.runtime, nil)
		clusters[name] = cluster
	}
	return srv, clusters
}

// compareShop publishes east/orders and west/orders: 25 unchanged workloads,
// five changed ones, one on each side only, and a namespace "empty".
func compareShop(t *testing.T) (*server, map[string]compareCluster) {
	t.Helper()
	srv, clusters := compareServer(t, "east", "west")
	env := func(value string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) { s.Containers[0].Env = []corev1.EnvVar{{Name: "API_KEY", Value: value}} }
	}
	from := func(name string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) {
			s.Containers[0].EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: name}}}}
		}
	}
	// The variable's value is the ConfigMap's name alone, at the start of a cell.
	keyFrom := func(name string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) {
			s.Containers[0].Env = []corev1.EnvVar{{Name: "MODE", ValueFrom: &corev1.EnvVarSource{
				ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: name}, Key: "mode"}}}}
		}
	}
	image := func(image string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) { s.Containers[0].Image = image }
	}
	side := func(changes map[string]func(*corev1.PodSpec), only string) []*appsv1.Deployment {
		var out []*appsv1.Deployment
		for i := range 25 {
			out = append(out, compareDeployment("orders", fmt.Sprintf("steady-%02d", i), nil))
		}
		for name, change := range changes {
			out = append(out, compareDeployment("orders", name, change))
		}
		return append(out, compareDeployment("orders", only, nil))
	}
	clusters["east"].publish(compareResources([]string{"orders", "empty"}, side(map[string]func(*corev1.PodSpec){
		"checkout": image("registry.example.test/shop/app:1.4.0"), "pricing": env(compareCanaryRef),
		"discount": keyFrom("settings"), "catalog": from("catalog"),
		"worker": image("registry.example.test/shop/app:2.0.0"),
	}, "legacy")...))
	clusters["west"].publish(compareResources([]string{"orders", "empty"}, side(map[string]func(*corev1.PodSpec){
		"checkout": image("registry.example.test/shop/app:1.5.0"), "pricing": env(compareCanaryTgt),
		"discount": keyFrom(compareFormula), "catalog": from(compareHostile),
		"worker": func(s *corev1.PodSpec) {
			s.Containers[0].Image = "other.example.test/shop/app:3.0.0"
		},
	}, "adopted")...))
	return srv, clusters
}

func compareGet(t *testing.T, handler http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.SetBasicAuth("review", "synthetic")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	return w
}

const compareShopQuery = "ref_cluster=east&ref_ns=orders&tgt_cluster=west&tgt_ns=orders"
