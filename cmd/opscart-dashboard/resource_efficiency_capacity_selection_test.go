package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestReviewSelectionDetectsPVCRequestChanges(t *testing.T) {
	srv, h := reviewServer(t, "one")
	now := time.Now().UTC().Truncate(time.Second)
	original := boundPVC("shop", "data", 5)
	other := boundPVC("shop", "other", 9)
	setReviewScan(srv, "one", pvcAudit(now, original, other))
	page := reviewRequest(h, http.MethodGet, "/waste?cluster=one", nil)
	form := selectionFromPage(t, page.Body.String(), [2]string{"shop", "data"}, [2]string{"shop", "other"})
	for _, tc := range []struct {
		name  string
		known bool
		bytes int64
		want  int
	}{
		{"same", true, original.RequestedBytes, http.StatusOK},
		{"resized", true, 100 << 30, http.StatusConflict},
		{"unknown", false, 0, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			updated := original
			updated.RequestKnown, updated.RequestedBytes = tc.known, tc.bytes
			setReviewScan(srv, "one", pvcAudit(now.Add(time.Minute), other, updated))
			for _, format := range []string{"csv", "html", "xlsx"} {
				target := strings.Replace(reviewExport, "csv", format, 1)
				rec := reviewRequest(h, http.MethodPost, target, form)
				if rec.Code != tc.want {
					t.Errorf("%s: want %d, got %d", format, tc.want, rec.Code)
				}
				if tc.want == http.StatusConflict && rec.Header().Get("Content-Disposition") != "" {
					t.Errorf("%s: unexpected partial export", format)
				}
			}
		})
	}
}
