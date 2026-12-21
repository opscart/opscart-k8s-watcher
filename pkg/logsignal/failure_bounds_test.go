package logsignal

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// readLimit is the dashboard's bounded log read.
const readLimit = 256 << 10

// fill repeats records, stamped, until the log reaches size bytes.
func fill(size int, records func(i int) []string) []byte {
	var b strings.Builder
	for i, n := 0, 0; b.Len() < size; i++ {
		for _, r := range records(i) {
			b.WriteString(stamp(n, r))
			n++
		}
	}
	return []byte(b.String()[:size])
}

// Extraction is bounded and deterministic for every shape of large or
// hostile input: a full 256 KiB read, over-long lines, deep chains,
// repeated traces, malformed JSON and many independent failures.
func TestFailureBounds(t *testing.T) {
	deep := []string{"2026-12-21 10:00:00.000 ERROR [main] c.e.Deep : Failed to start PipelineHost", "java.lang.IllegalStateException: level 0"}
	for i := 1; i <= 1000; i++ {
		deep = append(deep, fmt.Sprintf("Caused by: com.example.deep.Level%dException: level %d", i, i), fmt.Sprintf("\tat com.example.deep.L%d.run(L%d.java:%d)", i, i, i))
	}
	cases := []struct {
		name  string
		data  []byte
		check func(t *testing.T, r Reading, fs []investigation.Observation)
	}{
		{"256 KiB of mixed traffic and failures", fill(readLimit, func(i int) []string {
			return append(runtimeTraffic(20), poolFailure...)
		}), func(t *testing.T, r Reading, fs []investigation.Observation) {
			if len(fs) != 1 || fs[0].Detail.Count < 50 || fs[0].Detail.Failure.Phase != "" {
				t.Errorf("%+v", fs)
			}
		}},
		{"over-long lines", []byte(stamp(0, "2026-12-21 10:00:00.000 ERROR [main] c.e.Big : Failed to load Catalog: "+strings.Repeat("LONGSECRET", 4<<10)) +
			stamp(1, strings.Repeat("x", 1<<20)) +
			stamp(2, "2026-12-21 10:00:02.000 ERROR [main] c.e.Small : Failed to load PriceList: price list not found")),
			func(t *testing.T, r Reading, fs []investigation.Observation) {
				if len(fs) != 1 || fs[0].Detail.Operation != "load_PriceList" || r.Omitted < 2 {
					t.Errorf("omitted %d failures %+v", r.Omitted, fs)
				}
			}},
		{"a 1000-deep exception chain", []byte(stampAll(deep)), func(t *testing.T, r Reading, fs []investigation.Observation) {
			if len(fs) != 1 || !fs[0].Detail.Failure.Partial || fs[0].Detail.Failure.Chain > maxReportLines {
				t.Errorf("%+v", fs)
			}
		}},
		{"one stack trace repeated", fill(readLimit, func(int) []string {
			return []string{"2026-12-21 10:00:00.000 ERROR [main] c.e.Q : Failed to poll OrderQueue",
				"com.example.q.OrderQueueUnavailableException: queue unavailable", "\tat com.example.q.Poller.poll(Poller.java:7)"}
		}), func(t *testing.T, r Reading, fs []investigation.Observation) {
			if len(fs) != 1 || fs[0].Detail.Count < 1000 {
				t.Errorf("%d failures, count %d", len(fs), fs[0].Detail.Count)
			}
		}},
		{"malformed JSON", fill(64<<10, func(i int) []string {
			return []string{`{"level":"error","msg":"Failed to load Catalog","error":{"type":"com.example.X`,
				`{"level":"error","msg":"Failed to load Catalog"}}}`, `{"level":`, `{"stack":"\u0000\ud800"}`, "}{"}
		}), func(t *testing.T, r Reading, fs []investigation.Observation) {
			if len(fs) > MaxFailures {
				t.Errorf("%d failures", len(fs))
			}
		}},
		{"many independent failures", fill(readLimit, func(i int) []string {
			return []string{fmt.Sprintf("2026-12-21 10:00:00.000 ERROR [w-%d] c.e.W : Failed to process Batch", i),
				fmt.Sprintf("com.example.batch.Shard%sUnavailableException: shard unavailable", strings.Repeat("Z", i%40+1)+fmt.Sprint(i)),
				"\tat com.example.batch.W.run(W.java:3)"}
		}), func(t *testing.T, r Reading, fs []investigation.Observation) {
			if len(fs) != MaxFailures || r.Recognized < 300 || r.Omitted != r.Recognized-MaxFailures {
				t.Errorf("%d failures, recognized %d, omitted %d", len(fs), r.Recognized, r.Omitted)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rd := read("app", investigation.RecencyPrevious)
			var first Reading
			full := allocated(func() { first = Observe(tc.data, rd) })
			if second := Observe(tc.data, rd); !reflect.DeepEqual(first, second) {
				t.Fatal("two reads of the same log differ")
			}
			// Memory grows linearly with the log, with or without the race
			// detector's instrumentation: twice the log, at most about twice
			// the allocation.
			if half := allocated(func() { Observe(tc.data[:len(tc.data)/2], rd) }); full > 3*half+(1<<20) {
				t.Errorf("allocated %d bytes for the log and %d for its first half", full, half)
			}
			var fs []investigation.Observation
			last := -1
			for i, o := range first.Observations {
				if o.Code == investigation.CodeApplicationFailure {
					fs = append(fs, o)
					if strings.Contains(fmt.Sprint(o.Detail), "LONGSECRET") {
						t.Error("an over-long line's text was kept")
					}
				}
				if !o.EvidenceAt.IsZero() && o.EvidenceAt.Before(first.Observations[max(last, 0)].EvidenceAt) {
					t.Errorf("observation %d out of line order", i)
				}
				if !o.EvidenceAt.IsZero() {
					last = i
				}
			}
			if len(first.Observations) > MaxObservations {
				t.Errorf("%d observations", len(first.Observations))
			}
			tc.check(t, first, fs)
			if len(fs) > 0 {
				if _, _, err := investigation.DiagnoseApplicationFailure(diagnosisCase(fs...)); err != nil {
					t.Errorf("diagnosis: %v", err)
				}
			}
		})
	}
}

// allocated is the memory f allocates.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// BenchmarkFailureExtraction measures extraction over the dashboard's
// read sizes.
func BenchmarkFailureExtraction(b *testing.B) {
	rd := read("app", investigation.RecencyPrevious)
	for _, bc := range []struct {
		name string
		data []byte
	}{
		{"200 lines", []byte(stampAll(springStartup(serviceBusRoot, variants()[0])))},
		{"256 KiB", fill(readLimit, func(i int) []string {
			return append(runtimeTraffic(20), springStartup(serviceBusRoot, variants()[i%len(variants())])...)
		})},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(bc.data)))
			for i := 0; i < b.N; i++ {
				Observe(bc.data, rd)
			}
		})
	}
}
