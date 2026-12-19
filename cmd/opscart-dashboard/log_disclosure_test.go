package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// Exercise the real evidence collector and provider serializer with a local sink.
// The sink rejects the request after capture. No generated response is needed.
func TestIncidentLogDisclosure(t *testing.T) {
	for _, tc := range []struct{ name, line, secret string }{
		{"json basic", `headers={"Authorization":"Basic dXNlcjpGQUtFLVBBU1MtMDAx"}`, "dXNlcjpG"},
		{"storage", "AccountKey=RkFLRS1LRVktMDAwMDAwMDAwMDAw==;EndpointSuffix=example.test", "RkFLRS1L"},
		{"encoded", "body=user%3Dsvc%26pass%3DFAKE-ENC-PW", "FAKE-ENC"},
		{"blob", "credentials blob c3ZjOkZBS0UtQjY0LVBX", "c3ZjOkZB"},
		{"cookie", "Cookie: SESSIONID=FAKE-SESSION; tracker=FAKE-SECOND", "FAKE-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captured := make(chan string, 1)
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct{ Input string }
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				select {
				case captured <- body.Input:
				default:
					t.Error("unexpected repeat request")
				}
				w.WriteHeader(http.StatusBadRequest)
			}))
			defer sink.Close()
			p, err := aianalysis.NewAIProvider(aianalysis.Config{
				Enabled: true, Provider: aianalysis.ProviderOpenAI, APIKey: "synthetic", Model: "fixture",
				AllowLoopbackHTTP: true,
				BaseURL:           sink.URL, Timeout: 5 * time.Second, IncidentEvidence: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			h := newEvidenceHarness(t, stampedLog("ERROR dispatch failed "+tc.line))
			h.srv.aiProvider = p
			preview := h.preview(t)
			if strings.Contains(strings.Join(previewDetails(preview.Items), " "), tc.secret) {
				t.Error("synthetic secret in evidence preview")
			}
			h.investigate(preview.SnapshotID)
			select {
			case input := <-captured:
				if strings.Contains(input, tc.secret) {
					t.Error("synthetic secret in provider input")
				}
				if !strings.Contains(input, "dispatch failed") {
					t.Error("missing diagnostic context")
				}
			default:
				t.Error("no request captured")
			}
		})
	}
}

func TestRedactAmbiguousCredentialBoundaries(t *testing.T) {
	for _, line := range []string{
		`Set-Cookie: k=FAKE; another=FAKE`,
		`{"proxy-authorization":"Basic FAKE"}`,
		`password="prefix [REDACTED] FAKE"`,
		`AccountKey='FAKE secret'`,
		`SharedAccessSignature=sv=1&sig=FAKE`,
		`user%253Dsvc%2526password%253DFAKE`,
		`pass=FAKE%20secret`,
		`{"Authorization":"Basic FAKE`,
		`authorization: "FAKE"`,
		`Basic FAKE`,
	} {
		got, _ := redactDiagnosticText("failed " + line)
		if strings.Contains(got, "FAKE") || !strings.HasPrefix(got, "failed ") {
			t.Error("failed to isolate synthetic credential")
		}
	}
}
