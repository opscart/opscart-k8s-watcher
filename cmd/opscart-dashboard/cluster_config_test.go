package main

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/kube/clientconfig"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestDashboardClusters(t *testing.T) {
	api := newFakeAPIServer(t)
	writeKubeconfig(t, "fixture", kubeconfigContext{"fixture", api})
	path := filepath.Join(t.TempDir(), "clusters.yaml")
	data := "clusters:\n- name: remote\n  auth: {type: kubeconfig, context: fixture}\n- name: host\n  auth: {type: in-cluster}\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	for _, flag := range []string{"clusters-config", "cluster", "clusters"} {
		cmd.Flags().String(flag, "", "")
	}
	names, factory, err := dashboardClusters(cmd)
	if err != nil || factory != nil || !slices.Equal(names, parseClusterList()) {
		t.Fatal("legacy selection changed")
	}
	if err := cmd.Flags().Set("clusters-config", path); err != nil {
		t.Fatal(err)
	}
	names, factory, err = dashboardClusters(cmd)
	if err != nil || !slices.Equal(names, []string{"remote", "host"}) {
		t.Fatalf("names=%v err=%v", names, err)
	}
	client, err := factory.clients()("remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CoreV1().Namespaces().List(t.Context(), metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	if api.lists.Load() != 1 {
		t.Fatal("alias did not reach the configured context")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := factory.clients()("host", nil); err == nil {
		t.Fatal("in-cluster entry fell back to kubeconfig")
	}
	if _, err := factory.clients()("fixture", nil); err == nil {
		t.Fatal("undeclared kubeconfig context accepted")
	}
	for _, flag := range []string{"cluster", "clusters"} {
		if err := cmd.Flags().Set(flag, ""); err != nil {
			t.Fatal(err)
		}
		if _, _, err := dashboardClusters(cmd); err == nil {
			t.Fatalf("explicit --%s accepted alongside config", flag)
		}
		cmd.Flags().Lookup(flag).Changed = false
	}
}

type clusterTestToken string

func (v clusterTestToken) Token(context.Context) (string, error) { return string(v), nil }

func TestConfiguredIdentityClient(t *testing.T) {
	api := newFakeAPIServer(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := clientconfig.Parse([]byte(fmt.Sprintf("clusters:\n- name: remote\n  server: %s\n  caFile: %q\n  auth: {type: azure-workload-identity}\n", api.URL, ca)))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	create := configuredClients(map[string]clientconfig.Spec{"remote": cfg.Clusters[0]}, func() (clientconfig.TokenSource, error) {
		calls++
		return clusterTestToken("sample"), nil
	})
	if _, err := create("missing", nil); err == nil || calls != 0 {
		t.Fatal("unknown cluster reached identity resolution")
	}
	counters := newAPICounters()
	c, err := create("remote", counters)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.CoreV1().Namespaces().List(t.Context(), metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || namespaceListCount(counters) != 1 || api.headers.Load().(http.Header).Get("Authorization") != "Bearer sample" {
		t.Fatal("expected a counted, authenticated API call")
	}
}

func TestClusterGuardBeforeDispatch(t *testing.T) {
	srv := &server{clusterList: []string{"one"}, auth: &authConfig{username: "operator", password: "fixture"}}
	for _, route := range []string{"/api/report?cluster=missing", "/investigate?cluster=missing", "/api/investigation/logs?cluster=one&cluster=missing"} {
		req := httptest.NewRequest("GET", route, nil)
		req.SetBasicAuth("operator", "fixture")
		w := httptest.NewRecorder()
		srv.newMux().ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest || len(srv.states) != 0 {
			t.Fatalf("route %s returned %d", route, w.Code)
		}
	}
}

func TestSharedAKSCredential(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "")
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "")
	var shared sharedAKSCredential
	if _, err := shared.get(); err == nil {
		t.Fatal("expected missing workload identity configuration to fail")
	}
	t.Setenv("AZURE_TENANT_ID", "00000000-0000-4000-8000-000000000001")
	t.Setenv("AZURE_CLIENT_ID", "00000000-0000-4000-8000-000000000002")
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", filepath.Join(t.TempDir(), "assertion"))
	first, err := shared.get()
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan clientconfig.TokenSource, 8)
	for i := 0; i < cap(results); i++ {
		go func() {
			source, err := shared.get()
			if err != nil {
				t.Errorf("get shared credential: %v", err)
			}
			results <- source
		}()
	}
	for i := 0; i < cap(results); i++ {
		if <-results != first {
			t.Fatal("expected one credential across clients")
		}
	}
}
