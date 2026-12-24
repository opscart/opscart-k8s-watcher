package logsignal

import (
	"fmt"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// maxRead is the most log the dashboard hands to one analysis.
const maxRead = 256 << 10

// benchLogs are the reads whose cost bounds one analysis request.
func benchLogs() map[string]string {
	fill := func(line string, size int) string {
		return stampAll(strings.Split(strings.Repeat(line+"\n", max(size/(len(line)+32), 1)), "\n"))
	}
	record := func(i int) string {
		return fmt.Sprintf(`{"level":"error","msg":"cannot store batch %d","error":{"type":"com.example.StoreException","message":"partition is sealed","stack":%q},"tags":[%s]}`,
			i, strings.Repeat("\tat com.example.Store.write(Store.java:12)\n", 40), strings.Repeat(`"x",`, 400)+`"x"`)
	}
	var large, several []string
	for i := range 40 {
		large = append(large, record(i))
	}
	for i := range 60 {
		several = append(several, fmt.Sprintf("ERROR com.example.Stage%c%cException: Failed to load Stage: shard %d is sealed", 'A'+i%26, 'A'+i/26, i),
			"\tat com.example.Stage.load(Stage.java:12)")
	}
	secrets := "ERROR cannot reach postgres://svc:S3cretValue1@db.example.test/x password=S3cretValue2 token S3cretValue3 for jane@example.test " +
		"tenant 9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d Authorization: Bearer S3cretValue4abcdef"
	return map[string]string{
		"1-short-failure":   stampAll([]string{"INFO starting", "ERROR cannot open ledger: period 2026-11 is locked"}),
		"2-spring-chain":    stampAll(springStartup(serviceBusRoot, springLayout{oneLine: true, indent: "\t", pad: " "})),
		"3-repeated-errors": fill("ERROR cannot open ledger: period 2026-11 is locked", 64<<10),
		"4-large-json":      stampAll(large),
		"5-many-failures":   stampAll(several),
		"6-maximum-input":   fill("2026-12-21 10:00:00.000 INFO [main] c.e.Worker : processed batch 4411 in 12 ms", maxRead),
		"7-long-malformed":  fill("ERROR com.example.ParseException: unexpected {\"a\":[{\"b\": '"+strings.Repeat("{x=1, \\\"", 900), maxRead),
		"8-many-redactions": fill(secrets, maxRead),
		"a-many-labels":     fill("ERROR com.example.ParseException: Failed to load Peers: "+strings.Repeat("(token=x) ", 780), maxRead),
		"b-many-addresses":  fill("ERROR com.example.ParseException: Failed to load Peers: "+strings.Repeat("redis://a:b@h ", 560), maxRead),
	}
}

func BenchmarkObserve(b *testing.B) {
	r := read("app", investigation.RecencyPrevious)
	logs := benchLogs()
	run := func(b *testing.B, data []byte) {
		if len(Observe(data, r).Observations) > MaxObservations {
			b.Fatal("too many observations")
		}
	}
	for name, text := range logs {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				run(b, []byte(text))
			}
		})
	}
	// The last output of a failed run whose log marks no error.
	r.Ending = EndingFailed
	for name, last := range map[string]string{"c-last-output": "glaze recipe is unsigned", "d-last-output-none": "processed batch 4411 in 12 ms"} {
		text := logs["6-maximum-input"] + stampAll([]string{last})
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				run(b, []byte(text))
			}
		})
	}
	r.Ending = EndingUnknown
	b.Run("9-concurrent", func(b *testing.B) {
		text := logs["2-spring-chain"]
		b.SetBytes(int64(len(text)))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				run(b, []byte(text))
			}
		})
	})
}

// BenchmarkConcurrentAnalyses measures one, four and eight investigations at
// once, over a normal and two worst-case logs. ns/op is the time until all
// have finished; the other metrics are per single analysis or for the
// process.
func BenchmarkConcurrentAnalyses(b *testing.B) {
	r := read("app", investigation.RecencyPrevious)
	logs := benchLogs()
	for _, name := range []string{"2-spring-chain", "7-long-malformed", "8-many-redactions", "a-many-labels"} {
		data := []byte(logs[name])
		for _, n := range []int{1, 4, 8} {
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				heap := watchHeap()
				b.SetBytes(int64(n * len(data)))
				b.ReportAllocs()
				var mu sync.Mutex
				var latencies []time.Duration
				for b.Loop() {
					var wg sync.WaitGroup
					for range n {
						wg.Add(1)
						go func() {
							defer wg.Done()
							start := time.Now()
							Observe(data, r)
							took := time.Since(start)
							mu.Lock()
							latencies = append(latencies, took)
							mu.Unlock()
						}()
					}
					wg.Wait()
				}
				live, objects := heap()
				slices.Sort(latencies)
				b.ReportMetric(latencies[len(latencies)/2].Seconds()*1e3, "ms-median")
				b.ReportMetric(latencies[len(latencies)-1].Seconds()*1e3, "ms-max")
				b.ReportMetric(float64(live)/(1<<20), "MiB-live")
				b.ReportMetric(float64(objects)/(1<<20), "MiB-heap")
			})
		}
	}
}

// watchHeap samples the heap until the returned function is called, which
// reports the most that a collection found live and the most that was
// occupied, garbage not yet collected included.
func watchHeap() func() (live, objects uint64) {
	runtime.GC()
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/memory/classes/heap/objects:bytes"}}
	done, stopped := make(chan struct{}), make(chan struct{})
	var live, objects uint64
	go func() {
		defer close(stopped)
		for {
			metrics.Read(samples)
			live, objects = max(live, samples[0].Value.Uint64()), max(objects, samples[1].Value.Uint64())
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	return func() (uint64, uint64) { close(done); <-stopped; return live, objects }
}
