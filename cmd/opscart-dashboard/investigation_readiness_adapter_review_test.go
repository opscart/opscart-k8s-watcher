package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"k8s.io/client-go/rest"
)

func TestReadinessAdapterReviewRecords(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       bool
		expiry     investigation.Expiry
	}{
		{"lab", "ERROR operation=acquire_token dependency=mock-identity status=401 detail=invalid_client: simulated client secret expired", true, investigation.ExpirySimulated},
		{"structured", `{"operation":"acquire_token","status":401,"direction":"outbound"}`, true, ""},
		{"unrelated expiry", "failed to acquire token status=401 cache entry expired", true, ""},
		{"uncertain expiry", "failed to acquire token status=401 client secret expired?", true, ""},
		{"inbound prefixed", `ERROR direction=inbound msg="token request failed" status=401`, false, ""},
		{"success", "token acquisition succeeded, downstream request returned HTTP 401", false, ""},
		{"duplicate status", `ERROR msg="token request failed" status=401 status=401`, false, ""},
		{"malformed", `ERROR msg="failed to acquire token status=401`, false, ""},
		{"drill", "fault drill: token request failed status=401 secret expired", true, investigation.ExpirySimulated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := classify(logLine(35, tc.text))
			if len(s.signals) > 1 || (len(s.signals) == 1) != tc.want || tc.want && s.signals[0].expiry != tc.expiry {
				t.Fatalf("got %+v", s.signals)
			}
		})
	}
}
func TestReadinessAdapterReviewRecent(t *testing.T) {
	body := strings.Repeat(logLine(2, "failed to acquire token status=401"), readinessMaxSignals) + logLine(35, "failed to acquire token status=401")
	h, api := collectHarness(t, body)
	r := runCollect(t.Context(), h, api, readinessRequestFixture())
	if _, ok := runObservation(r, investigation.CodeFailuresProximate); !ok || !r.presentation().Partial {
		t.Fatal("recent evidence lost or incomplete coverage hidden")
	}
}
func TestReadinessAdapterReviewTransport(t *testing.T) {
	for _, change := range []string{"scheme", "host", "raw path", "bad query", "opaque"} {
		t.Run(change, func(t *testing.T) {
			api := newFakeAPI(t)
			reader, b := openReader(t, api, defaultReadinessLimits)
			req := reader.client.CoreV1().RESTClient().Get().Namespace(rNamespace).Resource("pods").Name(rPod)
			if _, ok := reader.expect(req, podPath(rNamespace, rPod), url.Values{}, 1, 100); !ok {
				t.Fatal("setup")
			}
			r, _ := http.NewRequest("GET", req.URL().String(), nil)
			switch change {
			case "scheme":
				r.URL.Scheme = "http"
			case "host":
				r.Host = "other.invalid"
			case "raw path":
				r.URL.RawPath = strings.Replace(r.URL.Path, "/pods/", "%2Fpods%2F", 1)
			case "bad query":
				r.URL.RawQuery = "bad=%zz"
			case "opaque":
				r.URL.Opaque = "//other.invalid/unexpected"
			}
			if _, ok := reader.guard.admit(r); ok || b.usage().Requests != 0 {
				t.Fatal("unexpected request admitted")
			}
		})
	}
}

type reviewWarnings struct{ calls int }

func (w *reviewWarnings) HandleWarningHeader(_ int, _, _ string) { w.calls++ }
func TestReadinessAdapterReviewResponses(t *testing.T) {
	for _, code := range []int{403, 206, 200} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			api := newFakeAPI(t)
			api.logReply = func(*http.Request) *http.Response {
				resp := textReply(code, strings.Repeat(logLine(35, "failed to acquire token status=401"), 100))
				resp.Header.Set("Warning", `299 synthetic "private test value"`)
				return resp
			}
			w := &reviewWarnings{}
			factory := readinessReaders(func(c string) (*rest.Config, error) { cfg, e := api.resolve(c); cfg.WarningHandler = w; return cfg, e }, nil)
			reader, ok := factory(rCluster, newReadinessBudget(defaultReadinessLimits))
			if !ok {
				t.Fatal("open")
			}
			got := reader.currentLog(t.Context(), logRequest(100))
			api.assertClosed(t)
			if api.served() != got.bytes || got.bytes > 100 || w.calls > 0 || code == 206 && len(got.signals) != 0 || code == 403 && got.outcome != collectDenied || code == 200 && got.outcome != collectTruncated {
				t.Fatalf("served=%d charged=%d outcome=%s warnings=%d", api.served(), got.bytes, got.outcome, w.calls)
			}
		})
	}
}

func TestReadinessAdapterReviewLab(t *testing.T) {
	body := logLine(35, "ERROR operation=acquire_token dependency=mock-identity status=401 invalid_client: simulated client secret expired")
	h, api := collectHarness(t, body)
	r := runCollect(t.Context(), h, api, readinessRequestFixture())
	_, simulation := runObservation(r, investigation.CodeExpirySimulated)
	_, reported := runObservation(r, investigation.CodeExpiryReported)
	_, near := runObservation(r, investigation.CodeFailuresProximate)
	if r.stop != stopCollected || !simulation || reported || !near || !runHasGap(r, investigation.GapCauseUnverified) || api.count() != 3 {
		t.Fatalf("unexpected local result %+v", r.presentation())
	}
}
