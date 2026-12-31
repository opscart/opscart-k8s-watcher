package compare

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
)

const lab = "../../examples/compare-lab/"

// labConfigMaps reads the laboratory's manifests, which its overlays apply
// without renaming any ConfigMap.
func labConfigMaps(t *testing.T, files ...string) []*corev1.ConfigMap {
	t.Helper()
	var out []*corev1.ConfigMap
	for _, file := range files {
		data, err := os.ReadFile(lab + file)
		if err != nil {
			t.Fatal(err)
		}
		for documents := yaml.NewDecoder(bytes.NewReader(data)); ; {
			var m struct {
				Kind     string
				Metadata struct{ Name string }
				Data     map[string]string
				Binary   map[string]string `yaml:"binaryData"`
			}
			if err := documents.Decode(&m); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if m.Kind != "ConfigMap" || m.Metadata.Name == "" {
				t.Fatalf("%s holds %+v", file, m)
			}
			blobs := map[string][]byte{}
			for k, v := range m.Binary {
				if blobs[k], err = base64.StdEncoding.DecodeString(v); err != nil {
					t.Fatal(err)
				}
			}
			out = append(out, configMap(m.Metadata.Name, m.Data, binary(blobs)))
		}
	}
	return out
}

// These are the results that the laboratory's manifests imply. They are not
// a check of its live clusters.
func TestLaboratoryManifests(t *testing.T) {
	const common = "base/config/common/configmaps.yaml"
	reference := labConfigMaps(t, common, "base/config/reference/configmaps.yaml")
	target := labConfigMaps(t, common, "base/config/target/configmaps.yaml")
	runtimeEast := labConfigMaps(t, "scenarios/lab-runtime/prod-east/runtime-config.yaml")
	runtimeCentral := labConfigMaps(t, "scenarios/lab-runtime/prod-central/runtime-config.yaml")

	nonprod := snapshot("nonprod", []any{namespace("dev-orders"), namespace("qe-orders"), namespace("e2e-orders"), namespace("lab-empty"), namespace("payments"), namespace("lab-matching")})
	east := snapshot("east", []any{namespace("orders"), namespace("payments"), namespace("lab-runtime")})
	central := snapshot("central", []any{namespace("orders"), namespace("payments"), namespace("lab-runtime")})
	r := NewConfigMapReducer()
	// Every live namespace also holds its cluster's certificate.
	live := func(s Side, cms []*corev1.ConfigMap) ConfigMapSide {
		ca := configMap(rootCAConfigMap, map[string]string{"ca.crt": s.Cluster})
		return read(r, s, append([]*corev1.ConfigMap{ca}, cms...))
	}
	dev, qe := live(side("nonprod", "dev-orders", nonprod), reference), live(side("nonprod", "qe-orders", nonprod), target)
	primary := ConfigMapSummary{Total: 26, Unchanged: 16, Changed: 8, ReferenceOnly: 1, TargetOnly: 1}
	for _, tt := range []struct {
		id       string
		ref, tgt ConfigMapSide
		want     ConfigMapSummary
	}{
		{"COMP-01", dev, qe, primary},
		{"COMP-02", live(side("east", "orders", east), reference), live(side("central", "orders", central), target), primary},
		{"other cluster and namespace", dev, live(side("central", "orders", central), target), primary},
		{"E2E-01", qe, live(side("nonprod", "e2e-orders", nonprod), target), ConfigMapSummary{Total: 25, Unchanged: 25}},
		{"EMPTY-01", dev, live(side("nonprod", "lab-empty", nonprod), nil), ConfigMapSummary{Total: 25, ReferenceOnly: 25}},
		{"NONE-01", dev, read(r, side("nonprod", "no-such-namespace", nonprod), nil), ConfigMapSummary{Total: 25, NotComparable: 25}},
		{"RT-01", live(side("east", "lab-runtime", east), runtimeEast), live(side("central", "lab-runtime", central), runtimeCentral), ConfigMapSummary{Total: 1, Changed: 1}},
		{"PAY-01", live(side("nonprod", "payments", nonprod), nil), live(side("east", "payments", east), nil), ConfigMapSummary{}},
		{"PAY-02", live(side("east", "payments", east), nil), live(side("central", "payments", central), nil), ConfigMapSummary{}},
		{"MATCH-01", live(side("nonprod", "payments", nonprod), nil), live(side("nonprod", "lab-matching", nonprod), nil), ConfigMapSummary{}},
	} {
		t.Run(tt.id, func(t *testing.T) {
			result := mustCompareConfigMaps(t, tt.ref, tt.tgt)
			if result.Summary != tt.want {
				t.Errorf("summary = %+v, want %+v", result.Summary, tt.want)
			}
			if tt.want == primary {
				checkLabPrimary(t, result)
			}
			if tt.id == "RT-01" {
				if row := result.ConfigMaps[0]; row.Name != "runtime-config" || *row.ReferenceKeys != 2 || *row.TargetKeys != 2 || *row.Drift != (ConfigMapKeyDrift{Changed: 2}) {
					t.Errorf("row = %+v", row)
				}
			}
		})
	}
}

func checkLabPrimary(t *testing.T, result *ConfigMapResult) {
	t.Helper()
	data, err := os.ReadFile(lab + "expected/configmaps.json")
	if err != nil {
		t.Fatal(err)
	}
	var expected struct {
		Matching      []string          `json:"matching"`
		Different     map[string]string `json:"different"`
		ReferenceOnly []string          `json:"reference_only"`
		TargetOnly    []string          `json:"target_only"`
		Rows          int               `json:"rows"`
		NotCounted    []string          `json:"cluster_generated_not_counted"`
	}
	if err := json.Unmarshal(data, &expected); err != nil {
		t.Fatal(err)
	}
	want := map[string]ConfigMapStatus{}
	for status, names := range map[ConfigMapStatus][]string{ConfigMapUnchanged: expected.Matching, ConfigMapChanged: slices.Collect(maps.Keys(expected.Different)),
		ConfigMapReferenceOnly: expected.ReferenceOnly, ConfigMapTargetOnly: expected.TargetOnly} {
		for _, name := range names {
			want[name] = status
		}
	}
	if got := statuses(result); len(got) != expected.Rows || !maps.Equal(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	for i, e := range result.Excluded {
		if len(expected.NotCounted) != len(result.Excluded) || e.Name != expected.NotCounted[i] || e.Reference != PresencePresent || e.Target != PresencePresent {
			t.Errorf("excluded = %+v, want %v", result.Excluded, expected.NotCounted)
		}
	}

	// Written from the manifests, because the file describes these in prose.
	type counts struct {
		reference, target int
		drift             ConfigMapKeyDrift
	}
	changed := map[string]counts{
		"database-config":  {2, 2, ConfigMapKeyDrift{Changed: 1}},
		"redis-config":     {1, 1, ConfigMapKeyDrift{Changed: 1}},
		"kafka-config":     {2, 2, ConfigMapKeyDrift{ReferenceOnly: 1, TargetOnly: 1}},
		"feature-flags":    {2, 2, ConfigMapKeyDrift{Changed: 1}},
		"timeout-config":   {2, 1, ConfigMapKeyDrift{ReferenceOnly: 1}},
		"application-yaml": {1, 1, ConfigMapKeyDrift{Changed: 1}},
		"application-json": {1, 1, ConfigMapKeyDrift{Changed: 1}},
		"regional-config":  {2, 2, ConfigMapKeyDrift{Changed: 2}},
	}
	for _, row := range result.ConfigMaps {
		if row.Status != ConfigMapChanged {
			continue
		}
		if got := (counts{*row.ReferenceKeys, *row.TargetKeys, *row.Drift}); got != changed[row.Name] {
			t.Errorf("%s = %+v, want %+v", row.Name, got, changed[row.Name])
		}
		if row.Name == "timeout-config" && row.Keys[0].Reference.State != KeyEmpty {
			t.Errorf("IDLE_TIMEOUT = %+v, want an empty value and a missing key", row.Keys[0])
		}
	}
}
