package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

const labDir = ".."

// The expected results have to agree with themselves and with the policy.
func TestExpectedResultsAreConsistent(t *testing.T) {
	fields := map[string]bool{}
	for _, rule := range compare.Fields() {
		fields[string(rule.ID)] = true
	}
	all, err := loadComparisons(filepath.Join(labDir, "expected"), "full")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		rows, err := loadRows(filepath.Join(labDir, "expected"), c.Rows)
		if err != nil {
			t.Fatal(err)
		}
		var got compare.Summary
		byKind := map[compare.Kind]int{}
		for _, r := range rows {
			got.Total++
			byKind[r.Kind]++
			switch r.Pairing {
			case compare.PairingPaired:
				got.Paired++
			case compare.PairingReferenceOnly:
				got.ReferenceOnly++
			case compare.PairingTargetOnly:
				got.TargetOnly++
			case compare.PairingNotComparable:
				got.NotComparable++
			}
			switch r.Configuration {
			case compare.ConfigurationMatch:
				got.Match++
			case compare.ConfigurationDifferent:
				got.Different++
			}
			for _, d := range r.Differences {
				if field, _, _ := strings.Cut(d, " "); !fields[field] {
					t.Errorf("%s %s: unknown field %q", c.ID, r.Name, field)
				}
			}
		}
		if got != c.Summary {
			t.Errorf("%s: rows give %+v, the summary says %+v", c.ID, got, c.Summary)
		}
		for kind, n := range c.RowsByKind {
			if byKind[kind] != n {
				t.Errorf("%s: %d %s rows, want %d", c.ID, byKind[kind], kind, n)
			}
		}
	}
}

// The manifests have to hold the documented inventory. Rendering needs
// kubectl, but no cluster.
func TestManifestInventory(t *testing.T) {
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Skip("kubectl is not installed")
	}
	totalWorkloads, totalConfigMaps := 0, 0
	for _, tt := range []struct {
		dir                                           string
		deployments, statefulSets, daemonSets, config int
	}{
		{"overlays/dev-orders", 24, 4, 2, 25},
		{"overlays/qe-orders", 24, 4, 2, 25},
		{"overlays/e2e-orders", 24, 4, 2, 25},
		{"overlays/east-orders", 24, 4, 2, 25},
		{"overlays/central-orders", 24, 4, 2, 25},
		{"scenarios/payments/nonprod", 4, 0, 0, 0},
		{"scenarios/payments/prod-east", 4, 0, 0, 0},
		{"scenarios/payments/prod-central", 4, 0, 0, 0},
		{"scenarios/lab-matching", 4, 0, 0, 0},
		{"scenarios/lab-runtime/prod-east", 3, 0, 0, 1},
		{"scenarios/lab-runtime/prod-central", 3, 0, 0, 1},
	} {
		got := render(t, filepath.Join(labDir, tt.dir))
		if got["Deployment"] != tt.deployments || got["StatefulSet"] != tt.statefulSets ||
			got["DaemonSet"] != tt.daemonSets || got["ConfigMap"] != tt.config {
			t.Errorf("%s holds %v", tt.dir, got)
		}
		totalWorkloads += got["Deployment"] + got["StatefulSet"] + got["DaemonSet"]
		totalConfigMaps += got["ConfigMap"]
	}
	if totalWorkloads != 172 || totalConfigMaps != 127 {
		t.Errorf("%d workloads and %d ConfigMaps, want 172 and 127", totalWorkloads, totalConfigMaps)
	}
}

func render(t *testing.T, dir string) map[string]int {
	t.Helper()
	out, err := exec.Command("kubectl", "kustomize", dir).Output()
	if err != nil {
		t.Fatalf("%s: %v", dir, err)
	}
	count := map[string]int{}
	decoder := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(out), 4096)
	for {
		var object struct {
			appsv1.Deployment `json:",inline"`
			Data              map[string]any    `json:"data"`
			BinaryData        map[string]any    `json:"binaryData"`
			StringData        map[string]string `json:"stringData"`
			Type              corev1.SecretType `json:"type"`
		}
		if err := decoder.Decode(&object); errors.Is(err, io.EOF) {
			return count
		} else if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		count[object.Kind]++
	}
}

// Every canary must be in a manifest, or searching results for it says nothing.
func TestCanariesAreUsed(t *testing.T) {
	canaries, err := loadCanaries(filepath.Join(labDir, "expected"))
	if err != nil || len(canaries) == 0 {
		t.Fatalf("canaries: %v, %v", canaries, err)
	}
	var manifests []byte
	for _, root := range []string{"base", "scenarios"} {
		err := filepath.WalkDir(filepath.Join(labDir, root), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			manifests = append(manifests, data...)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if missing := slices.DeleteFunc(canaries, func(c string) bool { return bytes.Contains(manifests, []byte(c)) }); len(missing) > 0 {
		t.Errorf("%d canaries are in no manifest", len(missing))
	}
}

func TestConnectRefusesOtherClusters(t *testing.T) {
	for _, tt := range []struct{ kubeconfig, cluster string }{
		{"/nonexistent", "another-cluster"},
		{"", "opscart-nonprod"},
		{"/nonexistent", "opscart-nonprod"},
	} {
		if _, err := connect(tt.kubeconfig, tt.cluster); err == nil {
			t.Errorf("connect(%q, %q) succeeded", tt.kubeconfig, tt.cluster)
		}
	}
	remote := filepath.Join(t.TempDir(), "kubeconfig")
	config := "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster: {server: 'https://api.example.test:6443'}\n" +
		"users:\n- name: u\n  user: {}\ncontexts:\n- name: kind-opscart-nonprod\n  context: {cluster: c, user: u}\n"
	if err := os.WriteFile(remote, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := connect(remote, "opscart-nonprod"); err == nil {
		t.Error("connected to a server that is not on the loopback address")
	}
}
