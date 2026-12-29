package logsignal

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

const kubeletTime = "2026-12-28T10:00:00.000000000Z "

// failuresIn are the application failures one read presents.
func failuresIn(data string) (Reading, []investigation.Observation) {
	got := Observe([]byte(data), Read{Evidence: "log1", Ending: EndingFailed})
	var out []investigation.Observation
	for _, o := range got.Observations {
		if o.Code == investigation.CodeApplicationFailure {
			out = append(out, o)
		}
	}
	return got, out
}

// paddedJSON is a valid JSON record of exactly size bytes whose fields stand
// before the padding, amid it, or after it.
func paddedJSON(t *testing.T, size int, place string, fields map[string]any) string {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSuffix(strings.TrimPrefix(string(b), "{"), "}")
	pad := func(name string, n int) string { return `"` + name + `":"` + strings.Repeat("p", n) + `"` }
	room := size - len(body) - len("{,}") - len(pad("pad_a", 0))
	if place == "middle" {
		room -= len(pad("pad_b", 0)) + 1
	}
	if room < 0 {
		t.Fatalf("%d bytes do not hold %d", size, len(b))
	}
	out := ""
	switch place {
	case "beginning":
		out = "{" + body + "," + pad("pad_a", room) + "}"
	case "middle":
		out = "{" + pad("pad_a", room/2) + "," + body + "," + pad("pad_b", room-room/2) + "}"
	case "end":
		out = "{" + pad("pad_a", room) + "," + body + "}"
	}
	if len(out) != size || !json.Valid([]byte(out)) {
		t.Fatalf("fixture has %d bytes, want %d", len(out), size)
	}
	return out
}

// A record is measured in the application's bytes: without the kubelet
// timestamp and the line ending. Up to MaxRecord all of it is read, wherever
// the failure stands; above, none of it is.
func TestRecordLength(t *testing.T) {
	fields := map[string]any{"level": "error", "message": "cannot append entry", "exception": "com.example.LedgerClosedException: ledger 7 is closed"}
	for _, size := range []int{8 << 10, 16<<10 - 1, 16 << 10, 16<<10 + 1, 32 << 10, 64<<10 - 1, 64 << 10, 64<<10 + 1, 256 << 10, 1 << 20} {
		for _, place := range []string{"beginning", "middle", "end"} {
			record := paddedJSON(t, size, place, fields)
			for ending, line := range map[string]string{"LF": record + "\n", "CRLF": record + "\r\n", "none": record} {
				got, failures := failuresIn(kubeletTime + "INFO started\n" + kubeletTime + line)
				if size > MaxRecord {
					if len(failures) != 0 || got.Oversized != 1 || got.Omitted != 1 || got.Examined != 1 || got.Lines != 2 {
						t.Errorf("%d bytes, %s, %s: %+v", size, place, ending, got)
					}
					continue
				}
				if len(failures) != 1 || failures[0].Detail.Exception != "com.example.LedgerClosedException" ||
					failures[0].Detail.Failure.Reported.Text != "ledger 7 is closed" || got.Oversized != 0 || got.Omitted != 0 || got.Examined != 2 {
					t.Errorf("%d bytes, %s, %s: %+v", size, place, ending, got)
				}
			}
		}
	}
}

func TestRecordLengthCountsApplicationBytes(t *testing.T) {
	const fails = "ERROR Failed to open ledger /data/ledger.db: permission denied "
	fit := func(size int, unit string) string {
		s := fails + strings.Repeat(unit, (size-len(fails))/len(unit))
		return s + strings.Repeat("x", size-len(s))
	}
	for _, c := range []struct {
		name, line string
		read       bool
	}{
		{"an application timestamp is part of it", "2026-12-28T10:00:00Z " + fit(MaxRecord-len("2026-12-28T10:00:00Z "), "x"), true},
		{"and counts", "2026-12-28T10:00:00Z " + fit(MaxRecord, "x"), false},
		{"UTF-8 counts in bytes", fit(MaxRecord, "é"), true},
		{"UTF-8 beyond the limit", fit(MaxRecord+1, "é"), false},
		{"one carriage return ends the line", fit(MaxRecord, "x") + "\r", true},
		{"a second one is a byte of the record", fit(MaxRecord, "x") + "\r\r", false},
	} {
		got, failures := failuresIn(kubeletTime + c.line + "\n")
		if (len(failures) == 1) != c.read || (got.Oversized == 0) != c.read {
			t.Errorf("%s: %d failures, %+v", c.name, len(failures), got)
		}
	}
	// Without a kubelet timestamp every byte is the application's.
	if got, failures := failuresIn(fit(MaxRecord, "x") + "\n"); len(failures) != 1 || got.Oversized != 0 {
		t.Errorf("undated record at the limit: %+v", got)
	}
	if got, _ := failuresIn(fit(MaxRecord+1, "x") + "\n"); got.Oversized != 1 {
		t.Errorf("undated record above the limit: %+v", got)
	}
}

// A record that the read's byte limit cut is unreadable, whatever its length.
func TestCutRecordIsNotOversized(t *testing.T) {
	data := kubeletTime + "INFO started\n" + kubeletTime + "ERROR Failed to open ledger " + strings.Repeat("x", 2*MaxRecord)
	got := Observe([]byte(data), Read{Evidence: "log1", Ending: EndingFailed, Truncated: true})
	if got.Oversized != 0 || got.Omitted != 1 || len(got.Observations) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestOversizedRecords(t *testing.T) {
	noise := kubeletTime + "INFO dump " + strings.Repeat("x", 100<<10) + "\n"
	const fails, works = "ERROR Failed to connect to redis-0.cache.svc:6379: connection refused", "INFO Connected to redis-0.cache.svc:6379"
	got, failures := failuresIn(noise + noise + kubeletTime + fails + "\n" + noise)
	if len(failures) != 1 || got.Oversized != 3 || got.Examined != 1 {
		t.Fatalf("a short error among oversized records: %+v", got)
	}
	if r := failures[0].Detail.Failure.Recovery; r == investigation.RecoveryUnresolved || r == investigation.RecoveryRecovered {
		t.Errorf("a skipped record may hold the recovery, yet it is %q", r)
	}
	if _, failures = failuresIn(kubeletTime + fails + "\n" + noise + kubeletTime + works + "\n"); len(failures) != 1 || failures[0].Detail.Failure.Recovery != investigation.RecoveryRecovered {
		t.Errorf("a later success of the same peer recovers it: %+v", failures)
	}
	if _, failures = failuresIn(kubeletTime + "java.lang.IllegalStateException: first half\n" + noise + kubeletTime + "\tat com.example.A.b(A.java:7)\n"); len(failures) == 1 && failures[0].Detail.File != "" {
		t.Errorf("a trace continues across a skipped record: %+v", failures[0].Detail)
	}
}
