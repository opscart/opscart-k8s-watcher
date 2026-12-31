package main

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// BenchmarkCompare measures the parts of a request separately, with one
// workload in ten changed. "page" is a whole request: engine, presentation
// and the rendering of one page of rows.
func BenchmarkCompare(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Setenv("OPSCART_AUTH_USER", "review")
		b.Setenv("OPSCART_AUTH_PASS", "synthetic")
		t := &testing.T{}
		srv, clusters := compareServer(t, "east", "west")
		for name, tag := range map[string]string{"east": "1.0.0", "west": "2.0.0"} {
			var deployments []*appsv1.Deployment
			for i := range n {
				var change func(*corev1.PodSpec)
				if i%10 == 0 {
					change = func(s *corev1.PodSpec) { s.Containers[0].Image = "registry.example.test/shop/app:" + tag }
				}
				deployments = append(deployments, compareDeployment("orders", fmt.Sprintf("workload-%05d", i), change))
			}
			clusters[name].publish(compareResources([]string{"orders"}, deployments...))
		}
		selection := compareSelection{"east", "orders", "west", "orders"}
		result, _, err := srv.runComparison(selection)
		if err != nil {
			b.Fatal(err)
		}
		view := buildCompareView(result, nil)
		report := compareReport{Query: compareQuery{compareSelection: selection}, Result: result,
			Revision: view.Revision, Total: view.Rows, Rows: view.Rows}
		run := func(name string, work func(b *testing.B)) {
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					work(b)
				}
			})
		}
		run("engine", func(b *testing.B) {
			if _, _, err := srv.runComparison(selection); err != nil {
				b.Fatal(err)
			}
		})
		run("presentation", func(*testing.B) { buildCompareView(result, nil) })
		for _, size := range []string{"20", "200"} {
			run("page-"+size, func(b *testing.B) {
				w := httptest.NewRecorder()
				srv.handleComparePage(w, httptest.NewRequest("GET", "/compare?"+compareShopQuery+"&size="+size, nil))
				if w.Code != 200 {
					b.Fatal(w.Code)
				}
				b.ReportMetric(float64(w.Body.Len())/1024, "KiB")
			})
		}
		run("csv", func(b *testing.B) {
			var out bytes.Buffer
			if err := writeCompareCSV(&out, report); err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(out.Len())/1024, "KiB")
		})
		run("xlsx", func(b *testing.B) {
			var out bytes.Buffer
			if err := writeWorkbook(&out, compareSheets(report)); err != nil {
				b.Fatal(err)
			}
			b.ReportMetric(float64(out.Len())/1024, "KiB")
		})
	}
}
