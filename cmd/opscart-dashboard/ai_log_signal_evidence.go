package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// logSignalsEvidenceItem renders only fixed, actionable categories and
// counts. The stable form buckets volatile counts for evidence hashing.
func logSignalsEvidenceItem(preview logSignalsPreview) (aianalysis.EvidenceItem, string) {
	fixed := fmt.Sprintf("source=%s; container_role=%s; lines_requested=%d; byte_limit=%d",
		preview.Source, preview.ContainerRole, preview.LinesRequested, preview.ByteLimit)
	exact := fixed + fmt.Sprintf("; bytes_received=%d; raw_lines_included=%d", preview.BytesReceived, preview.RawLinesIncluded)
	stable := fixed + fmt.Sprintf("; bytes_received_bucket=%s; raw_lines_included=%d",
		logSignalCountBucket(preview.BytesReceived), preview.RawLinesIncluded)
	for _, signal := range preview.Signals {
		if !logSignalIsActionable(signal.Category) {
			continue
		}
		exact += fmt.Sprintf("; %s=%d", signal.Category, signal.Count)
		stable += fmt.Sprintf("; %s=%s", signal.Category, logSignalCountBucket(signal.Count))
	}
	summary := "Locally derived diagnostic signals (previous container logs)"
	if preview.Source == aiLogSignalsSourceCurrentContainer {
		summary = "Locally derived diagnostic signals (current container logs)"
	}
	return aianalysis.EvidenceItem{
		Type:            aianalysis.EvidenceLogSignals,
		ContainerOutput: true,
		Summary:         summary,
		Details:         exact,
	}, stable
}

// appendLogSignalsEvidence extends sanitized base evidence without reading logs.
func appendLogSignalsEvidence(capture warRoomAICapture, preview logSignalsPreview) (warRoomAICapture, error) {
	item, stableDetails := logSignalsEvidenceItem(preview)
	request := capture.Request
	request.Evidence = append(cloneEvidenceItems(capture.Request.Evidence), item)
	if _, err := validateAndEncodeWarRoomAIRequest(request); err != nil {
		return warRoomAICapture{}, err
	}
	stableItem := item
	stableItem.Details = stableDetails
	stableRequest := request
	stableRequest.Evidence = append(cloneEvidenceItems(capture.StableEvidence), stableItem)
	stableEncoded, err := validateAndEncodeWarRoomAIRequest(stableRequest)
	if err != nil {
		return warRoomAICapture{}, err
	}
	digest := sha256.Sum256(stableEncoded)
	refined := capture
	refined.Request = request
	refined.Hash = hex.EncodeToString(digest[:])
	refined.StableEvidence = stableRequest.Evidence
	return refined, nil
}

// Validate the exact generated record again where evidence leaves the dashboard.
// A type label alone cannot establish that a string contains only fixed counters.
func validSignalRecord(item aianalysis.EvidenceItem) bool {
	if len(item.Details) > 4096 {
		return false
	}
	fields := strings.Split(item.Details, "; ")
	if len(fields) < 7 || len(fields) > 6+len(logSignalCategoryOrder) {
		return false
	}
	n, err := strconv.Atoi(strings.TrimPrefix(fields[4], "bytes_received="))
	if err != nil || n < 1 || n > int(investigationLogMaxBytes) {
		return false
	}
	counts := make(map[logSignalCategory]int)
	for _, field := range fields[6:] {
		name, value, ok := strings.Cut(field, "=")
		count, err := strconv.Atoi(value)
		if !ok || err != nil || count <= 0 || count > int(investigationLogTailLines) {
			return false
		}
		counts[logSignalCategory(name)] = count
	}
	// Rebuilding drops unknown names, duplicate keys and non-actionable categories.
	preview := buildLogSignalsPreview(counts, n)
	if fields[0] == "source="+aiLogSignalsSourceCurrentContainer {
		preview.Source = aiLogSignalsSourceCurrentContainer
	}
	expected, _ := logSignalsEvidenceItem(preview)
	return item == expected
}
