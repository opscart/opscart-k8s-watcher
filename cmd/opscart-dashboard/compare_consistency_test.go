package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	corev1 "k8s.io/api/core/v1"
)

// compareLive is two clusters whose workloads can change between a review and
// its export.
type compareLive struct {
	clusters map[string]compareCluster
	// rolling and images are keyed by cluster/workload.
	rolling map[string]bool
	// unobserved: the controller has not seen the specification yet.
	unobserved map[string]bool
	images     map[string]string
}

var compareLiveNames = []string{"alpha", "beta", "gamma"}

func (l compareLive) publish() {
	for name, cluster := range l.clusters {
		resources := compareResources([]string{"orders"})
		for _, workload := range compareLiveNames {
			d := compareDeployment("orders", workload, func(s *corev1.PodSpec) {
				s.Containers[0].Env = []corev1.EnvVar{{Name: "API_KEY", Value: compareCanaryRef + name}}
				if image := l.images[name+"/"+workload]; image != "" {
					s.Containers[0].Image = image
				}
			})
			// A Pod still terminating: runtime state only.
			if l.rolling[name+"/"+workload] {
				d.Status.Replicas = 1
			}
			if l.unobserved[name+"/"+workload] {
				d.Generation = 1
			}
			resources.Deployments = append(resources.Deployments, d)
		}
		cluster.publish(resources)
	}
}

func TestCompareExportConsistency(t *testing.T) {
	roll := func(key string) func(compareLive) {
		return func(l compareLive) { l.rolling[key] = !l.rolling[key] }
	}
	image := func(key string) func(compareLive) {
		return func(l compareLive) { l.images[key] = "registry.example.test/shop/app:9.9.9" }
	}
	cases := []struct {
		name, filter string
		change       func(compareLive)
		refused      string // empty when the export must succeed
	}{
		{"unrelated health", "&q=alpha", roll("west/beta"), ""},
		{"health inside the inventory", "", roll("west/alpha"), ""},
		{"health of a row the health filter keeps", "&health=same", roll("west/alpha"), "health"},
		{"health moves a row into the filtered set", "&health=different", roll("west/alpha"), "health"},
		{"health of a filtered-out row under a health filter", "&health=same&q=alpha", roll("west/beta"), ""},
		// gamma goes from "different" to "unknown": never "same".
		{"health of a row outside the health filter", "&health=same",
			func(l compareLive) { l.unobserved["west/gamma"] = true }, ""},
		{"configuration", "", image("west/alpha"), "configuration"},
		{"configuration of a filtered-out row", "&q=alpha", image("west/beta"), "configuration"},
		{"evidence", "", func(l compareLive) {
			state := l.clusters["west"].runtime.ClusterState()
			state.SetKindHealth(clusterstate.ResourceHorizontalPodAutoscalers,
				clusterstate.AvailabilityStale, clusterstate.FailureUnreachable)
			state.Publish()
		}, "evidence"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, clusters := compareServer(t, "east", "west")
			live := compareLive{clusters, map[string]bool{}, map[string]bool{}, map[string]string{}}
			if c.name == "health of a row outside the health filter" {
				live.rolling["west/gamma"] = true // "different", so not kept
			}
			live.publish()
			mux := srv.newMux()
			query := compareShopQuery + c.filter
			csvPath, xlsxPath := compareExportLinks(t, mux, query)

			c.change(live)
			if c.name != "evidence" {
				live.publish()
			}
			for _, path := range []string{csvPath, xlsxPath} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.SetBasicAuth("review", "synthetic")
				req.Header.Set("Accept", "application/json")
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, req)
				if strings.Contains(w.Body.String(), "CANARY") {
					t.Fatal("protected value disclosed")
				}
				if c.refused == "" {
					if w.Code != http.StatusOK {
						t.Fatalf("%s = %d %s, want an export", path, w.Code, w.Body)
					}
					continue
				}
				var refusal compareRefusal
				if err := json.Unmarshal(w.Body.Bytes(), &refusal); err != nil || w.Code != http.StatusConflict ||
					refusal.Reason != c.refused || w.Header().Get("Content-Disposition") != "" {
					t.Fatalf("%s = %d %q, want a %s refusal", path, w.Code, w.Body, c.refused)
				}
				if strings.Contains(refusal.Refresh, "rev=") {
					t.Errorf("refresh link keeps the reviewed revision: %s", refusal.Refresh)
				}
				// A direct visit gets text to read, not a file.
				plain := compareGet(t, mux, path)
				if plain.Code != http.StatusConflict || !strings.HasPrefix(plain.Header().Get("Content-Type"), "text/plain") {
					t.Errorf("direct visit = %d %v", plain.Code, plain.Header())
				}
			}
			// Reviewing again makes the export work.
			csvPath, xlsxPath = compareExportLinks(t, mux, query)
			for _, path := range []string{csvPath, xlsxPath} {
				if w := compareGet(t, mux, path); w.Code != http.StatusOK {
					t.Errorf("after refresh %s = %d %s", path, w.Code, w.Body)
				}
			}
		})
	}
}
