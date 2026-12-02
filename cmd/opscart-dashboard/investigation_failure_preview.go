package main

import (
	"encoding/json"
	"net/http"
)

// previewRedactionPolicy is what the Evidence page shows: class names are not
// permitted, and Java diagnostics come from the existing extractor.
var previewRedactionPolicy = redactionPolicy{useStructured: true}

type failureBlockPreviewResponse struct {
	Pod           string          `json:"pod"`
	Container     string          `json:"container"`
	Source        string          `json:"source"`
	TailLines     int64           `json:"tail_lines"`
	Status        string          `json:"status"` // "selected" or "none"
	Ambiguous     bool            `json:"ambiguous"`
	OmittedBlocks int             `json:"omitted_blocks"`
	Blocks        []redactedBlock `json:"blocks"`
}

// handleInvestigationFailurePreview is an explicit, operator-requested preview of
// what sanitization would keep from each independent failure block. It performs
// the same single bounded log read as the log preview, sanitizes on the server,
// and returns only redacted entries and omission reasons: raw block text is never
// in the response, never logged and never stored. It makes no AI provider call.
func (srv *server) handleInvestigationFailurePreview(w http.ResponseWriter, r *http.Request) {
	read, ok := srv.readInvestigationLogs(w, r)
	if !ok {
		return
	}
	selection := selectFailureBlocks(read.data)
	response := failureBlockPreviewResponse{
		Pod: read.pod, Container: read.container, Source: read.source, TailLines: investigationLogTailLines,
		Status: "none", Ambiguous: selection.Ambiguous, OmittedBlocks: selection.OmittedBlocks,
		Blocks: redactFailureSelection(read.data, selection, previewRedactionPolicy),
	}
	if response.Blocks == nil {
		response.Blocks = []redactedBlock{}
	}
	if len(response.Blocks) > 0 {
		response.Status = "selected"
	}
	for i := range response.Blocks {
		if response.Blocks[i].Entries == nil {
			response.Blocks[i].Entries = []string{}
		}
		if response.Blocks[i].Omissions == nil {
			response.Blocks[i].Omissions = []string{}
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(response)
}
