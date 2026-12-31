package main

import (
	"encoding/csv"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// compareSeven publishes one workload that differs in seven independent ways.
// It also holds protected values that are equal on both sides.
func compareSeven(t *testing.T) *server {
	t.Helper()
	srv, clusters := compareServer(t, "east", "west")
	publish := func(name, tag, cpu, memory string, replicas int32, secret, path, config string) {
		d := compareDeployment("orders", "settlement-worker", func(s *corev1.PodSpec) {
			c := &s.Containers[0]
			c.Image = "registry.example.test/shop/settlement:" + tag
			c.Resources.Requests = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse(cpu)}
			c.Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse(memory)}
			c.Env = []corev1.EnvVar{
				{Name: "API_KEY", Value: compareCanaryRef},
				{Name: "DB_PASSWORD", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: "password"}}},
			}
			c.EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: config}}}}
			c.ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{
				HTTPGet: &corev1.HTTPGetAction{Path: path, Port: intstr.FromInt32(8080)}}}
		})
		d.Spec.Replicas = &replicas
		d.Annotations = map[string]string{"note": compareCanaryTgt}
		clusters[name].publish(compareResources([]string{"orders"}, d))
	}
	publish("east", "1.4.0", "250m", "512Mi", 2, "db-v1", "/ready", "settings-v1")
	publish("west", "1.5.0", "500m", "1Gi", 3, "db-v2", "/healthz", "settings-v2")
	return srv
}

var compareSevenFields = []compare.FieldID{
	compare.FieldImageTag, compare.FieldRequestCPU, compare.FieldLimitMemory, compare.FieldScalingReplicas,
	compare.FieldEnvSecretName, compare.FieldProbeHTTPPath, compare.FieldEnvFromSource,
}

func TestCompareSevenDifferences(t *testing.T) {
	mux := compareSeven(t).newMux()
	body := compareBody(t, mux, "/compare?"+compareShopQuery, http.StatusOK)
	// The row summarizes the first field and shows that field's values.
	mustContain(t, body, "Showing 1–1 of 1 workload", "Replicas &#43;6 more",
		`data-state="declared">2</td>`, `data-state="declared">3</td>`)
	tiles := map[string]string{}
	for _, m := range compareTileRe.FindAllStringSubmatch(body, -1) {
		tiles[m[1]] = m[2]
	}
	if tiles[""] != "1" || tiles["changed"] != "1" || tiles["unchanged"] != "0" {
		t.Errorf("summary = %v", tiles)
	}
	if n := strings.Count(body, `class="cmp-row"`); n != 1 {
		t.Errorf("rows = %d, want 1", n)
	}
	if n := strings.Count(body, `class="cmp-diff"`); n != len(compareSevenFields) {
		t.Errorf("detail differences = %d, want %d", n, len(compareSevenFields))
	}
	if strings.Contains(body, "CANARY") {
		t.Error("the page discloses a protected value")
	}

	for _, id := range compareSevenFields {
		page := compareBody(t, mux, "/compare?"+compareShopQuery+"&field="+string(id), http.StatusOK)
		mustContain(t, page, "Showing 1–1 of 1 workload")
	}
	page := compareBody(t, mux, "/compare?"+compareShopQuery+"&field="+string(compare.FieldLimitCPU), http.StatusOK)
	mustContain(t, page, "No rows match the filters")

	csvPath, xlsxPath := compareExportLinks(t, mux, compareShopQuery)
	csvBody := compareGet(t, mux, csvPath).Body.String()
	records, err := csv.NewReader(strings.NewReader(csvBody)).ReadAll()
	if err != nil || len(records) != 1+len(compareSevenFields) {
		t.Fatalf("CSV records = %d, %v", len(records), err)
	}
	column := slices.Index(records[0], "Field ID")
	var exported []compare.FieldID
	for _, record := range records[1:] {
		exported = append(exported, compare.FieldID(record[column]))
	}
	want := slices.Clone(compareSevenFields)
	slices.Sort(exported)
	slices.Sort(want)
	if !slices.Equal(exported, want) {
		t.Errorf("CSV fields = %v, want %v", exported, want)
	}
	sheets := workbookText(t, compareGet(t, mux, xlsxPath).Body.Bytes())
	if len(sheets) != 3 || len(sheets[1]) != 2 || len(sheets[2]) != 1+len(compareSevenFields) {
		t.Fatalf("workbook sheets = %d, want one workload and seven differences", len(sheets))
	}
	for _, text := range []string{csvBody, strings.Join(slices.Concat(sheets[1]...), "\n"), strings.Join(slices.Concat(sheets[2]...), "\n")} {
		if strings.Contains(text, "CANARY") {
			t.Error("an export discloses a protected value")
		}
	}
}

func TestCompareSummaryContext(t *testing.T) {
	app := compare.Location{Container: "app", ContainerType: compare.ContainerRegular}
	migrate := compare.Location{Container: "migrate", ContainerType: compare.ContainerInit, Item: "#2"}
	env := compare.Location{Container: "app", ContainerType: compare.ContainerRegular, Key: "DB_PASSWORD"}
	for _, c := range []struct {
		name    string
		at      compare.Location
		count   containerCount
		counted bool
		want    string
	}{
		{"only container", app, containerCount{regular: 1}, true, ""},
		{"one of several", app, containerCount{regular: 2}, true, "container app"},
		{"unknown count", app, containerCount{}, false, "container app"},
		{"variable", env, containerCount{regular: 1}, true, "DB_PASSWORD"},
		{"only init container", migrate, containerCount{regular: 2, init: 1}, true, ""},
		{"one of several init", migrate, containerCount{regular: 1, init: 2}, true, "container migrate"},
	} {
		if got := summaryWhere(c.at, c.count, c.counted); got != c.want {
			t.Errorf("%s = %q, want %q", c.name, got, c.want)
		}
	}
	label := summaryLabel(compare.Difference{Field: compare.FieldImageTag, Location: migrate})
	if label != "Init container image tag" {
		t.Errorf("init label = %q", label)
	}
}
