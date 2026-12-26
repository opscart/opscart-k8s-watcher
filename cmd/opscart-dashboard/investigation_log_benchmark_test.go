package main

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
)

// BenchmarkLocalAnalysis measures one analysis request, from the form to the
// rendered panel, against a fake cluster whose log reads cost no network
// time. It reports the latency distribution, log requests and log bytes.
func BenchmarkLocalAnalysis(b *testing.B) {
	log := func(rows, size int, last ...string) []byte {
		l := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
		l.fill(rows, size)
		l.add(last...)
		return l.Bytes()
	}
	failure := "ERROR Failed to open ledger /data/ledger.db: permission denied"
	stack := []string{"ERROR request failed", "java.lang.IllegalStateException: ledger is closed"}
	for range 40 {
		stack = append(stack, "    at com.example.ledger.LedgerService.append(LedgerService.java:118)")
	}
	var stacks []string
	for range 190 {
		stacks = append(stacks, stack...)
	}
	var errors []string
	for i := range 5000 {
		errors = append(errors, "ERROR Failed to open ledger /data/"+strconv.Itoa(i)+"/"+strings.Repeat("d", 300)+".db: permission denied")
	}
	for _, bc := range []struct {
		name string
		log  []byte
	}{
		{"one_request_small", log(200, 100, failure)},
		{"one_request_128KiB", log(900, 100, failure)},
		{"two_requests_2MiB", log(9000, 370, failure)},
		{"three_requests_byte_cut", log(9000, 600, failure)},
		{"three_requests_16KiB_records", log(600, 16000, failure)},
		{"two_requests_stack_traces", log(3000, 100, stacks...)},
		{"two_requests_error_records", log(3000, 100, errors...)},
	} {
		b.Run(bc.name, func(b *testing.B) {
			pod := backoffPod("trace-1", "uid-trace-1")
			h := newLocalHarness(b, map[string][]runtime.Object{"lab": {pod}}, map[string]*corev1.Pod{"lab": pod})
			requests, bytes := 0, 0
			h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
				data := serveLog(bc.log, o)
				requests, bytes = requests+1, bytes+len(data)
				return data, nil
			}
			form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
			html := func(r *http.Request) { r.Header.Set("Accept", "text/html") }
			for range 5 { // warm up templates, patterns and the heap
				h.post("lab", form, html)
			}
			requests, bytes = 0, 0
			took := make([]time.Duration, 0, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				began := time.Now()
				if w := h.post("lab", form, html); w.Code != http.StatusOK {
					b.Fatal(w.Body.String())
				}
				took = append(took, time.Since(began))
			}
			b.StopTimer()
			slices.Sort(took)
			ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
			b.ReportMetric(ms(took[len(took)/2]), "p50-ms")
			b.ReportMetric(ms(took[(len(took)*95+99)/100-1]), "p95-ms")
			b.ReportMetric(ms(took[len(took)-1]), "max-ms")
			b.ReportMetric(float64(requests)/float64(b.N), "log-requests/op")
			b.ReportMetric(float64(bytes)/float64(b.N), "log-bytes/op")
		})
	}
}
