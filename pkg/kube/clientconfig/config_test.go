package clientconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseValidConfigForEachAuthType(t *testing.T) {
	ca := newAPIRecorder(t).writeCAFile(t)
	cfg, err := Parse([]byte(`
clusters:
  - name: development
    server: https://cluster-a.example.invalid
    caFile: ` + ca + `
    auth:
      type: azure-workload-identity
  - name: integration
    auth:
      type: kubeconfig
      context: integration
  - name: management
    auth:
      type: in-cluster
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Clusters) != 3 {
		t.Fatalf("clusters = %d, want 3", len(cfg.Clusters))
	}
	want := []AuthType{AuthAzureWorkloadIdentity, AuthKubeconfig, AuthInCluster}
	for i, auth := range want {
		if cfg.Clusters[i].Auth.Type != auth {
			t.Errorf("cluster %d type = %q, want %q", i, cfg.Clusters[i].Auth.Type, auth)
		}
	}
	if cfg.Clusters[0].Auth.Type.TokenBased() != true || cfg.Clusters[1].Auth.Type.TokenBased() || cfg.Clusters[2].Auth.Type.TokenBased() {
		t.Error("only azure-workload-identity should be token based")
	}
}

func TestLoadReadsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clusters.yaml")
	if err := os.WriteFile(path, []byte("clusters:\n  - name: management\n    auth:\n      type: in-cluster\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || len(cfg.Clusters) != 1 {
		t.Fatalf("Load: cfg=%v err=%v", cfg, err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Error("Load of a missing file must fail")
	}
}

func TestParseRejectsInvalidConfig(t *testing.T) {
	ca := newAPIRecorder(t).writeCAFile(t)
	badCA := filepath.Join(t.TempDir(), "bad.crt")
	if err := os.WriteFile(badCA, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	token := func(extra string) string {
		return "clusters:\n  - name: development\n" + extra + "    auth:\n      type: azure-workload-identity\n"
	}
	good := "    server: https://cluster-a.example.invalid\n    caFile: " + ca + "\n"

	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"empty document", "", "empty"},
		{"no clusters", "clusters: []\n", "at least one cluster"},
		{"malformed yaml", "clusters: [", "parsing cluster configuration"},
		{"multiple documents", "clusters:\n  - name: a\n    auth: {type: in-cluster}\n---\nclusters: []\n", "exactly one YAML document"},
		{"unknown top-level field", "clusters:\n  - name: a\n    auth: {type: in-cluster}\nextra: 1\n", "field extra not found"},
		{"unknown cluster field", "clusters:\n  - name: a\n    insecureSkipTLSVerify: true\n    auth: {type: in-cluster}\n", "insecureSkipTLSVerify"},
		{"unknown auth field", "clusters:\n  - name: a\n    auth: {type: in-cluster, token: x}\n", "field token not found"},
		{"missing name", "clusters:\n  - auth: {type: in-cluster}\n", "name is required"},
		{"duplicate name", "clusters:\n  - name: a\n    auth: {type: in-cluster}\n  - name: a\n    auth: {type: in-cluster}\n", "duplicate cluster name"},
		{"upper-case name", "clusters:\n  - name: Prod\n    auth: {type: in-cluster}\n", "must be 1-63 lower-case"},
		{"name with slash", "clusters:\n  - name: a/b\n    auth: {type: in-cluster}\n", "must be 1-63 lower-case"},
		{"name too long", "clusters:\n  - name: " + strings.Repeat("a", 64) + "\n    auth: {type: in-cluster}\n", "must be 1-63 lower-case"},
		{"reserved current-context", "clusters:\n  - name: current-context\n    auth: {type: in-cluster}\n", "reserved"},
		{"missing auth type", "clusters:\n  - name: a\n", "auth.type is required"},
		{"unknown auth type", "clusters:\n  - name: a\n    auth: {type: static-token}\n", `unknown auth.type "static-token"`},
		{"kubeconfig without context", "clusters:\n  - name: a\n    auth: {type: kubeconfig}\n", "auth.context is required"},
		{"kubeconfig with server", "clusters:\n  - name: a\n    server: https://cluster-a.example.invalid\n    auth: {type: kubeconfig, context: a}\n", "server conflicts"},
		{"kubeconfig with caFile", "clusters:\n  - name: a\n    caFile: /etc/ca.crt\n    auth: {type: kubeconfig, context: a}\n", "caFile conflicts"},
		{"in-cluster with context", "clusters:\n  - name: a\n    auth: {type: in-cluster, context: a}\n", "auth.context conflicts"},
		{"in-cluster with server", "clusters:\n  - name: a\n    server: https://cluster-a.example.invalid\n    auth: {type: in-cluster}\n", "server conflicts"},
		{"token auth with kubeconfig context", "clusters:\n  - name: development\n" + good + "    auth:\n      type: azure-workload-identity\n      context: a\n", "auth.context conflicts"},
		{"token auth without server", token("    caFile: " + ca + "\n"), "server is required"},
		{"http server", token("    server: http://cluster-a.example.invalid\n    caFile: " + ca + "\n"), "must be an https:// URL"},
		{"schemeless server", token("    server: cluster-a.example.invalid\n    caFile: " + ca + "\n"), "must be an https:// URL"},
		{"server without host", token("    server: https://\n    caFile: " + ca + "\n"), "must include a host"},
		{"server with credentials", token("    server: https://user:pw@cluster-a.example.invalid\n    caFile: " + ca + "\n"), "must not embed credentials"},
		{"server with query", token("    server: https://cluster-a.example.invalid?x=1\n    caFile: " + ca + "\n"), "query or fragment"},
		{"unparseable server", token("    server: \"https://cluster-a.example.invalid:port\"\n    caFile: " + ca + "\n"), "not a valid URL"},
		{"token auth without caFile", token("    server: https://cluster-a.example.invalid\n"), "caFile is required"},
		{"relative caFile", token("    server: https://cluster-a.example.invalid\n    caFile: ca.crt\n"), "absolute path"},
		{"missing caFile on disk", token("    server: https://cluster-a.example.invalid\n    caFile: " + filepath.Join(t.TempDir(), "absent.crt") + "\n"), "caFile:"},
		{"invalid CA content", token("    server: https://cluster-a.example.invalid\n    caFile: " + badCA + "\n"), "no valid PEM certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatalf("Parse succeeded, want error containing %q (cfg=%+v)", tt.want, cfg)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not contain %q", err, tt.want)
			}
		})
	}
}

func TestParseReportsAllProblemsAtOnce(t *testing.T) {
	_, err := Parse([]byte("clusters:\n  - name: a\n    auth: {type: nope}\n  - name: Bad\n    auth: {type: in-cluster}\n"))
	if err == nil || !strings.Contains(err.Error(), "clusters[0]") || !strings.Contains(err.Error(), "clusters[1]") {
		t.Fatalf("want errors for both clusters, got %v", err)
	}
}

func TestClusterNamesIndependentOfAuthType(t *testing.T) {
	for _, name := range []string{"in-cluster", "kubeconfig", "all"} {
		if _, err := Parse([]byte("clusters:\n- name: " + name + "\n  auth: {type: in-cluster}\n")); err != nil {
			t.Errorf("name %q: %v", name, err)
		}
	}
}
