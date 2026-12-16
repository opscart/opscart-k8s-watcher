package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestDescribeNodeCommandQuotesAndTargetsContext(t *testing.T) {
	srv := &server{kubectlContexts: map[string]string{"alias": "real ctx'$(x)"}}
	cmd := srv.describeNodeCommand("alias", "node'; rm -rf /")
	want := `kubectl describe node 'node'\''; rm -rf /' --context 'real ctx'\''$(x)'`
	if cmd.Text != want || cmd.Placeholder || cmd.Note != "" {
		t.Fatalf("got %q", cmd.Text)
	}
	if strings.Contains(cmd.Text, "delete") || strings.Contains(cmd.Text,
		"drain") || strings.Contains(cmd.Text, "cordon") {
		t.Fatal("command must be read-only")
	}
}

func TestDescribeNodeCommandUnmappedAliasIsPlaceholderNotDefaultContext(t *testing.T) {
	srv := &server{kubectlContexts: map[string]string{}}
	for _, cluster := range []string{"workload-id-cluster", ""} {
		cmd := srv.describeNodeCommand(cluster, "n1")
		if !cmd.Placeholder || !strings.Contains(cmd.Text,
			"--context "+kubectlContextPlaceholder) || cmd.Note == "" {
			t.Fatalf("cluster %q: %+v", cluster, cmd)
		}
	}
	if !strings.Contains(srv.describeNodeCommand("x", "n1").Note, "not mapped") {
		t.Fatal("limitation must be explained")
	}
}

func TestLegacyKubectlContextsMapNamedClustersOnly(t *testing.T) {
	got := legacyKubectlContexts([]string{"a", "", "b"})
	if len(got) != 2 || got["a"] != "a" || got["b"] != "b" {
		t.Fatalf("got %v", got)
	}
}

func TestNodesPageRendersCommandWithClusterContextAndPlaceholderNote(t *testing.T) {
	srv := fleetServer()
	srv.kubectlContexts = map[string]string{"alpha": "alpha-context"}
	_, body := fxGet(t, srv, "/infrastructure?scope=all&open=alpha-n02&open_cluster=alpha")
	if !strings.Contains(body, `data-command="kubectl describe node &#39;alpha-n02&#39; --context &#39;alpha-context&#39;"`) {
		t.Fatal("alpha node must target alpha's context")
	}
	_, body = fxGet(t, srv, "/infrastructure?scope=all&open=beta-n01&open_cluster=beta")
	if !strings.Contains(body, "--context &lt;kubectl-context&gt;") || !strings.Contains(body,
		"is not mapped to a kubeconfig context") {
		t.Fatal("unmapped cluster must show the placeholder and limitation")
	}
}

func TestDashboardKubectlContextsFromClusterConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clusters.yaml")
	data := "clusters:\n- name: remote\n  auth: {type: kubeconfig, context: real-context}\n- name: host\n  auth: {type: in-cluster}\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.Flags().String("clusters-config", "", "")
	legacy, err := dashboardKubectlContexts(cmd, []string{"x", "y"})
	if err != nil || legacy["x"] != "x" || len(legacy) != 2 {
		t.Fatalf("flag-configured clusters map to their own context: %v %v", legacy, err)
	}
	if err := cmd.Flags().Set("clusters-config", path); err != nil {
		t.Fatal(err)
	}
	got, err := dashboardKubectlContexts(cmd, []string{"remote", "host"})
	if err != nil || got["remote"] != "real-context" {
		t.Fatalf("alias must map to the declared kubeconfig context: %v %v", got, err)
	}
	if _, ok := got["host"]; ok {
		t.Fatal("in-cluster alias has no kubectl context and must stay unmapped")
	}
}
