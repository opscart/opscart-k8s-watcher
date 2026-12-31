package compare

import (
	"fmt"
	"runtime"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
)

// benchmarkRequest builds n workloads per side in two clusters, with an
// autoscaler for every fourth one. When drifting, every second pair has one
// of the ten drifts and every twentieth name exists on one side only.
func benchmarkRequest(n int, drifting bool) Request {
	build := func(namespace string, target bool) []any {
		var out []any
		for i := range n {
			name := fmt.Sprintf("service-%05d", i)
			if drifting && target && i%20 == 19 {
				name += "-new"
			}
			d := deployment(namespace, name, func(d *appsv1.Deployment) { d.Spec.Template = serviceTemplate(target) })
			if drifting && target && i%2 == 1 {
				d.Spec.Template = serviceTemplate(false)
				drifts[i/2%len(drifts)].edit(d)
			}
			out = append(out, d)
			if i%4 == 0 {
				out = append(out, hpa(namespace, "apps/v1", "Deployment", name))
			}
		}
		return out
	}
	return Request{Reference: side("c1", "shop", snapshot("c1", build("shop", false))),
		Target: side("c2", "shop", snapshot("c2", build("shop", true)))}
}

func BenchmarkCompare(b *testing.B) {
	for _, drifting := range []bool{false, true} {
		for _, n := range []int{100, 1000, 10000} {
			name := "matching"
			if drifting {
				name = "drifting"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				req := benchmarkRequest(n, drifting)
				b.ReportAllocs()
				for b.Loop() {
					if _, err := Compare(req); err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
				b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/float64(n), "µs/workload")
				b.ReportMetric(retained(req)/float64(n), "retained-B/workload")
			})
		}
	}
}

// retained measures the heap a finished result keeps alive by itself, which
// is what a result store would hold. The snapshots stay alive throughout.
func retained(req Request) float64 {
	const copies = 8
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	results := make([]*Result, copies)
	for i := range results {
		results[i], _ = Compare(req)
	}
	after := heap()
	runtime.KeepAlive(results)
	runtime.KeepAlive(req)
	return float64(after-before) / copies
}
