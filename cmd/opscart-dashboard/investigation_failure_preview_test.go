package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
)

const previewPath = "/api/investigation/failure-blocks/preview?cluster=prod&ns=payments&pod=payments-0&container=app&type=crash_loop"

// previewHarness serves the real dashboard mux, with authentication, over a pod whose
// current and previous log read returns raw. The fake AI provider must stay unused.
type previewHarness struct {
	srv      *server
	provider *fakeWarRoomAIProvider
	appLog   bytes.Buffer
}

func newPreviewHarness(t *testing.T, restarts int32, read func() ([]byte, error)) *previewHarness {
	t.Helper()
	scan, db, pod := aiLogSignalsCrashFixture("prod", restarts, true, false, 0)
	h := &previewHarness{provider: &fakeWarRoomAIProvider{response: testWarRoomAIResponse()}}
	h.srv, _, _ = newAILogSignalsTestServer("prod", scan, db, h.provider, pod)
	h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, opts *corev1.PodLogOptions) ([]byte, error) {
		if opts.TailLines == nil || *opts.TailLines != investigationLogTailLines || opts.LimitBytes == nil || *opts.LimitBytes != investigationLogMaxBytes || !opts.Timestamps {
			t.Fatalf("preview did not reuse the log read limits: %+v", opts)
		}
		return read()
	}
	log.SetOutput(&h.appLog)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return h
}

func (h *previewHarness) get(previous bool) *httptest.ResponseRecorder {
	target := previewPath
	if previous {
		target += "&previous=true"
	}
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.SetBasicAuth("operator", "test-password")
	recorder := httptest.NewRecorder()
	h.srv.newMux().ServeHTTP(recorder, request)
	return recorder
}

func decodePreview(t *testing.T, recorder *httptest.ResponseRecorder) failureBlockPreviewResponse {
	t.Helper()
	if recorder.Code != http.StatusOK {
		t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
	}
	var response failureBlockPreviewResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func (h *previewHarness) assertBoundaries(t *testing.T, body string, leaked ...string) {
	t.Helper()
	if h.provider.calls != 0 {
		t.Errorf("preview made %d AI provider calls", h.provider.calls)
	}
	for _, value := range leaked {
		if strings.Contains(body, value) || strings.Contains(h.appLog.String(), value) {
			t.Errorf("%q reached the browser response or the application log", value)
		}
	}
}

func TestFailureBlockPreviewEndpointKeepsEachBlocksOwnStatus(t *testing.T) {
	const (
		wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient' from /etc/app/ve.xml password=SEED-PW-1; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
		otherVe = "Caused by: example.sdk.VeException: Failed to instantiate LibraryContext object, status code: 612; description: VE_ERROR_NETWORK_TIMEOUT"
		first   = "Caused by: VeException operation=instantiate_LibraryContext status_code=571 error=VE_ERROR_CANNOT_VERIFY_CERT"
		second  = "Caused by: VeException operation=instantiate_LibraryContext status_code=612 error=VE_ERROR_NETWORK_TIMEOUT"
	)
	firstBlock := []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}
	for _, tc := range []struct {
		name        string
		secondBlock []string
		wantSecond  string
	}{
		{"different status", []string{wrapper, springFrame, otherVe, veFrame}, second},
		{"no status", []string{wrapper, springFrame, veWithoutFacts, veFrame}, "Caused by: VeException"},
	} {
		for _, previous := range []bool{false, true} {
			name := tc.name + "/current"
			if previous {
				name = tc.name + "/previous"
			}
			t.Run(name, func(t *testing.T) {
				lines := append(append(append([]string{}, firstBlock...), "INFO heartbeat ok token=SEED-TOKEN user=alice@example.org"), tc.secondBlock...)
				h := newPreviewHarness(t, 4, func() ([]byte, error) { return []byte(stamped(lines...)), nil })
				recorder := h.get(previous)
				response := decodePreview(t, recorder)
				if response.Status != "selected" || !response.Ambiguous || len(response.Blocks) != 2 {
					t.Fatalf("response = %+v", response)
				}
				if got := response.Blocks[0].Entries; len(got) != 2 || got[1] != first {
					t.Errorf("first block entries = %q", got)
				}
				if got := response.Blocks[1].Entries; len(got) != 2 || got[1] != tc.wantSecond {
					t.Errorf("second block entries = %q", got)
				}
				if strings.Contains(strings.Join(response.Blocks[1].Entries, "\n"), "571") {
					t.Error("the first block's status was copied into the second")
				}
				for _, reason := range []string{"message_withheld", "native_block_message_withheld"} {
					if !strings.Contains(strings.Join(response.Blocks[0].Omissions, ","), reason) {
						t.Errorf("first block omissions = %q, want %s", response.Blocks[0].Omissions, reason)
					}
				}
				h.assertBoundaries(t, recorder.Body.String(), "SEED-PW-1", "SEED-TOKEN", "alice@example.org", "/etc/app/ve.xml", "Failed to instantiate")
				if got := recorder.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q", got)
				}
			})
		}
	}
}

func TestFailureBlockPreviewEndpointWhenLogsAreUnavailable(t *testing.T) {
	t.Run("read fails", func(t *testing.T) {
		h := newPreviewHarness(t, 4, func() ([]byte, error) { return nil, errors.New("upstream said SEED-ERR-TEXT") })
		recorder := h.get(false)
		if recorder.Code != http.StatusBadGateway || strings.TrimSpace(recorder.Body.String()) != `{"error":"logs could not be read"}` {
			t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
		}
		// The existing log endpoint already logs the read error itself; only the
		// browser response must stay free of it.
		if h.provider.calls != 0 || strings.Contains(recorder.Body.String(), "SEED-ERR-TEXT") {
			t.Errorf("provider calls=%d body=%s", h.provider.calls, recorder.Body.String())
		}
	})
	t.Run("previous logs do not exist", func(t *testing.T) {
		h := newPreviewHarness(t, 0, func() ([]byte, error) { t.Fatal("log read attempted"); return nil, nil })
		recorder := h.get(true)
		if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "previous logs are unavailable") {
			t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
		}
		h.assertBoundaries(t, recorder.Body.String())
	})
	t.Run("log access disabled", func(t *testing.T) {
		h := newPreviewHarness(t, 4, func() ([]byte, error) { t.Fatal("log read attempted"); return nil, nil })
		h.srv.logsEnabled = false
		recorder := h.get(false)
		if recorder.Code != http.StatusNotFound || !strings.Contains(recorder.Body.String(), "disabled") {
			t.Fatalf("status %d: %s", recorder.Code, recorder.Body.String())
		}
		h.assertBoundaries(t, recorder.Body.String())
	})
	t.Run("no failures in the read", func(t *testing.T) {
		h := newPreviewHarness(t, 4, func() ([]byte, error) { return []byte(stamped("INFO started", "INFO ready")), nil })
		response := decodePreview(t, h.get(false))
		if response.Status != "none" || response.Blocks == nil || len(response.Blocks) != 0 {
			t.Fatalf("response = %+v", response)
		}
		h.assertBoundaries(t, "")
	})
	t.Run("requires authentication", func(t *testing.T) {
		h := newPreviewHarness(t, 4, func() ([]byte, error) { t.Fatal("log read attempted"); return nil, nil })
		recorder := httptest.NewRecorder()
		h.srv.newMux().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, previewPath, nil))
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", recorder.Code)
		}
	})
}

// A PEM-delimited region is excluded from the whole read, not from each slice of it.
func TestFailureBlockPreviewExcludesPEMRegionAcrossTheWholeRead(t *testing.T) {
	const (
		insideException = "org.example.boot.BeanCreationException: inside SEED-PEM-MESSAGE"
		insideCause     = "Caused by: example.sdk.InsideException: Failed to instantiate InsideContext, status code: 701; description: INSIDE_ERROR_SEED_SYMBOL"
		outsideCause    = "Caused by: example.sdk.OutsideException: Failed to instantiate OutsideContext, status code: 802; description: OUTSIDE_ERROR_NETWORK"
		outside         = "Caused by: OutsideException operation=instantiate_OutsideContext status_code=802 error=OUTSIDE_ERROR_NETWORK"
	)
	lines := []string{
		"-----BEGIN PRIVATE KEY-----",
		insideException, "\tat example.Inside.run(Inside.java:1)", insideCause, "Status: 701 INSIDE_ERROR_SEED_SYMBOL",
		"-----END PRIVATE KEY-----",
		"org.example.boot.BeanCreationException: outer failure", "\tat example.Outer.run(Outer.java:2)", outsideCause,
	}
	for _, previous := range []bool{false, true} {
		h := newPreviewHarness(t, 4, func() ([]byte, error) { return []byte(stamped(lines...)), nil })
		recorder := h.get(previous)
		response := decodePreview(t, recorder)
		if len(response.Blocks) != 1 || !strings.Contains(strings.Join(response.Blocks[0].Entries, "\n"), outside) {
			t.Fatalf("previous=%v blocks = %+v", previous, response.Blocks)
		}
		h.assertBoundaries(t, recorder.Body.String(), "SEED-PEM-MESSAGE", "InsideException", "InsideContext", "701", "INSIDE_ERROR_SEED_SYMBOL")
	}
}
