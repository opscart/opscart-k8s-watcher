package main

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

func classify(lines ...string) logScan {
	return classifyLog(strings.NewReader(strings.Join(lines, "")))
}

// Token acquisition rejected with 401 in one complete record is found in
// structured JSON, key/value and common text formats. Its time is the
// kubelet's, never the application's own.
func TestReadinessClassifySignals(t *testing.T) {
	records := map[string]string{
		"json":         `{"level":"error","msg":"failed to acquire token","status":401,"time":"2020-01-01T00:00:00Z","secret":"` + rSentinel + `"}`,
		"json string":  `{"message":"token request failed","status_code":"401","url":"https://idp.invalid/` + rSentinel + `"}`,
		"json nested":  `{"msg":"AcquireTokenForClient failed","http":{"status":503},"statusCode":401}`,
		"key/value":    `level=error msg="token acquisition failed" status=401 tenant=` + rSentinel,
		"text":         `ERROR failed to obtain access token: status 401 Unauthorized (` + rSentinel + `)`,
		"text phrase":  `token refresh failed: 401 Unauthorized`,
		"text http":    `Error acquiring token from identity endpoint, HTTP 401`,
		"crlf":         "msg=\"token request failed\" status=401\r",
		"outbound kv":  `direction=outbound msg="token request failed" status=401`,
		"json logfmty": `{"msg":"Fetching token failed","code":401,"code_text":"x"}`,
	}
	for name, record := range records {
		t.Run(name, func(t *testing.T) {
			s := classify(logLine(10, "starting"), logLine(35, record))
			if len(s.signals) != 1 || s.omitted != 0 || s.err != nil {
				t.Fatalf("signals %+v omitted %d", s.signals, s.omitted)
			}
			want := logSignal{kind: investigation.KindTokenFailure, lineAt: rat(35), status: 401}
			if s.signals[0] != want {
				t.Fatalf("signal %+v", s.signals[0])
			}
		})
	}
}

// Records that are not a token acquisition rejected with 401 by this
// application are not signals. Those that might be but cannot be read
// safely are counted as omitted.
func TestReadinessClassifyRejects(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		omitted int
	}{
		{"inbound access log", []string{logLine(35, `10.0.0.1 - - "POST /oauth/token HTTP/1.1" 401 12`)}, 0},
		{"inbound json", []string{logLine(35, `{"msg":"token request failed","status":401,"direction":"inbound"}`)}, 0},
		{"inbound client", []string{logLine(35, `{"msg":"token request failed","status":401,"client_ip":"10.0.0.9"}`)}, 0},
		{"incoming text", []string{logLine(35, `incoming request token rejected status=401`)}, 0},
		{"token validation", []string{logLine(35, `invalid bearer token status=401`)}, 0},
		{"probe-only 503", []string{logLine(35, `readiness check failed with status 503`)}, 0},
		{"acquisition 503", []string{logLine(35, `failed to acquire token status=503`)}, 0},
		{"no token", []string{logLine(35, `upstream returned status 401`)}, 0},
		{"adjacent records", []string{logLine(35, `failed to acquire token`), logLine(35, `status=401`)}, 1},
		{"ambiguous operation", []string{logLine(35, `acquire token failed while validating token status=401`)}, 1},
		{"probe mention", []string{logLine(35, `readiness probe: failed to acquire token status=401`)}, 1},
		{"two statuses", []string{logLine(35, `{"msg":"token request failed status 503","status":401}`)}, 1},
		{"no stated status", []string{logLine(35, `failed to acquire token (401)`)}, 1},
		{"malformed json", []string{logLine(35, `{"msg":"failed to acquire token","status":401`)}, 1},
		{"duplicate key", []string{logLine(35, `{"msg":"failed to acquire token","status":503,"Status":401}`)}, 1},
		{"trailing data", []string{logLine(35, `{"msg":"failed to acquire token","status":401} x`)}, 1},
		{"broken quote", []string{logLine(35, `msg="failed to acquire token status=401`)}, 1},
		{"drill without expiry", []string{logLine(35, `{"msg":"failed to acquire token","status":401,"simulated":true}`)}, 1},
		{"malformed timestamp", []string{"2026-13-01T10:00:35Z failed to acquire token status=401\n"}, 1},
		{"missing timestamp", []string{"failed to acquire token status=401\n"}, 1},
		{"partial line", []string{logLine(30, "ok"), strings.TrimSuffix(logLine(35, `failed to acquire token status=401`), "\n")}, 1},
		{"over-long line", []string{logLine(35, `failed to acquire token status=401 `+strings.Repeat("x", readinessMaxLine)), logLine(36, "ok")}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := classify(tc.lines...)
			if len(s.signals) != 0 || s.omitted != tc.omitted || s.err != nil {
				t.Fatalf("signals %+v omitted %d err %v", s.signals, s.omitted, s.err)
			}
		})
	}
}

// Expiry is the record's own statement, simulated when it marks a drill.
func TestReadinessClassifyExpiry(t *testing.T) {
	cases := map[string]investigation.Expiry{
		`failed to acquire token: client secret expired, status=401`:                       investigation.ExpiryReported,
		`failed to acquire token: secret not expired, status=401`:                          investigation.ExpiryNone,
		`{"msg":"token request failed: credential expired","status":401,"simulated":true}`: investigation.ExpirySimulated,
		`msg="token request failed: credential expired" status=401 fault=expiry`:           investigation.ExpirySimulated,
		`failed to acquire token status=401 retry in 2s`:                                   investigation.ExpiryNone,
		`token acquisition failed (simulated fault injection): token expired, status 401`:  investigation.ExpirySimulated,
	}
	for record, want := range cases {
		s := classify(logLine(35, record))
		if len(s.signals) != 1 || s.signals[0].expiry != want {
			t.Fatalf("%s: %+v omitted %d", record, s.signals, s.omitted)
		}
	}
}

// At most readinessMaxSignals are kept; the rest are counted.
func TestReadinessClassifyCap(t *testing.T) {
	var lines []string
	for i := range readinessMaxSignals + 4 {
		lines = append(lines, logLine(i, `failed to acquire token status=401`))
	}
	s := classify(lines...)
	if len(s.signals) != readinessMaxSignals || s.omitted != 4 {
		t.Fatalf("signals %d omitted %d", len(s.signals), s.omitted)
	}
}

// Memory stays bounded by the line buffer and signal cap however long the
// stream, and the signals retain nothing from the records. Classification
// itself allocates about one line buffer; buffering the stream or
// allocating per line would exceed a quarter of it. Allocation is counted
// process-wide, so the least of several runs is compared.
func TestReadinessClassifyBounded(t *testing.T) {
	streams := map[string]func() io.Reader{
		"one endless line": func() io.Reader { return endless('x') },
		"endless records": func() io.Reader {
			return io.MultiReader(strings.NewReader(logLine(35,
				`failed to acquire token status=401 `+rSentinel)), endless('\n'))
		},
		"endless candidates": func() io.Reader {
			return io.MultiReader(strings.NewReader(logLine(35, "x")), endless('t'))
		},
	}
	for name, stream := range streams {
		measure := func(limit int64) uint64 {
			least := uint64(1 << 62)
			for range 5 {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				s := classifyLog(io.LimitReader(stream(), limit))
				runtime.ReadMemStats(&after)
				if s.bytes != limit || s.err != nil {
					t.Fatalf("%s: bytes %d err %v", name, s.bytes, s.err)
				}
				if strings.Contains(fmt.Sprintf("%#v", s), rSentinel) {
					t.Fatalf("%s: record text retained", name)
				}
				least = min(least, after.TotalAlloc-before.TotalAlloc)
			}
			return least
		}
		if alloc := measure(1 << 20); alloc > 256<<10 {
			t.Fatalf("%s: allocated %d bytes for a 1 MiB stream", name, alloc)
		}
	}
}
