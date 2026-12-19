package main

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// Presentation helpers for the AI Analysis template. They only reshape values
// the handler already set from the cached scan, the incident store and the AI
// cache; none of them reads Kubernetes, the store or the provider.

// aiCitedText is result text and the evidence numbers the server bound to it.
// Refs is empty unless the text ends in a reference list that names only
// items of the request the result was generated from.
type aiCitedText struct {
	Text string
	Refs []int
}

// aiResultStep is one recommendation of an incident result: the action, which
// is a next check unless the result's ActionKind says remediation, and its
// observable success criterion.
type aiResultStep struct {
	Number int // the action's step number; Verify is the next one
	Action aiCitedText
	Verify string
}

// aiEvidenceRow is one numbered evidence item of the request a result was
// generated from. Cited marks an item the incident result references.
type aiEvidenceRow struct {
	Index   int
	Type    string
	Summary string
	Heading string // readable display form of Summary
	Details string
	Cited   bool
}

// aiStatusLabels are the readable forms of investigationAIPageData.Status.
var aiStatusLabels = map[string]string{
	"NOT_CONFIGURED": "Not configured",
	"NOT_GENERATED":  "Not generated",
	"GENERATING":     "Generating",
	"GENERATED":      "Generated",
	"STALE":          "Stale",
	"ERROR":          "Failed",
}

func (d investigationAIPageData) StatusLabel() string {
	if label, ok := aiStatusLabels[d.Status]; ok {
		return label
	}
	return d.Status
}

// ResourceKind and ResourceName are the shared header's heading parts.
func (d investigationAIPageData) ResourceKind() string {
	if kind, _, _ := strings.Cut(d.WorkloadLabel, "/"); kind != "" {
		return kind
	}
	return "Workload"
}

func (d investigationAIPageData) ResourceName() string {
	if _, name, ok := strings.Cut(d.WorkloadLabel, "/"); ok && name != "" {
		return name
	}
	switch {
	case d.NodeScoped:
		return d.NodeName
	case d.NamespaceScoped:
		return d.Namespace
	case d.PodName != "":
		return d.PodName
	}
	return "Selected issue"
}

func (d investigationAIPageData) SeverityLabel() string { return severityLabel(d.Severity) }

// SeverityRecorded reports a severity taken from the cached result's captured
// issue because the issue is not in the latest scan.
func (d investigationAIPageData) SeverityRecorded() bool {
	return d.SeverityFromRecord && d.Severity != ""
}

// ScanFreshness is always true: this tab never reads Kubernetes, so the
// header's freshness is the last successful scan.
func (d investigationAIPageData) ScanFreshness() bool { return true }

// Finding is the result summary. Only an incident result carries server-bound
// evidence references; a scan result's text is shown as written.
func (d investigationAIPageData) Finding() aiCitedText {
	if d.Result == nil {
		return aiCitedText{}
	}
	if !d.IncidentResult {
		return aiCitedText{Text: d.Result.Summary}
	}
	return splitEvidenceRefs(d.Result.Summary, len(d.GenerationEvidence))
}

// Steps are an incident result's recommendations in their returned order.
func (d investigationAIPageData) Steps() []aiResultStep {
	if d.Result == nil || !d.IncidentResult {
		return nil
	}
	steps := make([]aiResultStep, 0, len(d.Result.Recommendations))
	for i, rec := range d.Result.Recommendations {
		steps = append(steps, aiResultStep{Number: 2*i + 1, Action: splitEvidenceRefs(rec.Action, len(d.GenerationEvidence)), Verify: rec.Rationale})
	}
	return steps
}

// Remediation reports that the incident result itself classifies its action
// as remediation; anything else is presented as a next check.
func (d investigationAIPageData) Remediation() bool {
	return d.Result != nil && d.Result.ActionKind == "remediation"
}

// UsedEvidence is the evidence the shown result was generated from, numbered
// as the provider saw it, with the items an incident result references.
func (d investigationAIPageData) UsedEvidence() []aiEvidenceRow {
	cited := map[int]bool{}
	if d.Result != nil && d.IncidentResult {
		for _, refs := range d.Result.EvidenceUsed {
			ids, _ := evidenceRefs(refs, len(d.GenerationEvidence))
			for _, id := range ids {
				cited[id] = true
			}
		}
	}
	return evidenceRows(d.GenerationEvidence, cited)
}

// CurrentEvidenceRows are the locally prepared scan evidence items for display.
func (d investigationAIPageData) CurrentEvidenceRows() []aiEvidenceRow {
	return evidenceRows(d.CurrentEvidence, nil)
}

// CitedCount is the number of distinct evidence items the result references.
func (d investigationAIPageData) CitedCount() int {
	n := 0
	for _, row := range d.UsedEvidence() {
		if row.Cited {
			n++
		}
	}
	return n
}

// ExcerptSent reports that the result's request carried a log excerpt, and
// LogGapRef is the number of the item recording why no excerpt was sent.
func (d investigationAIPageData) ExcerptSent() bool {
	return hasEvidenceType(d.GenerationEvidence, aianalysis.EvidenceLogExcerpt)
}
func (d investigationAIPageData) LogGapRef() int { return logAvailabilityRef(d.GenerationEvidence) }

// ExcerptIncluded and LogGapRef describe a previewed request the same way.
func (p *previewedEvidence) ExcerptIncluded() bool {
	for _, item := range p.Items {
		if item.Type == string(aianalysis.EvidenceLogExcerpt) {
			return true
		}
	}
	return false
}

func (p *previewedEvidence) LogGapRef() int {
	for _, item := range p.Items {
		if item.Summary == containerLogAvailability {
			return item.Index
		}
	}
	return 0
}

// containerLogAvailability is the summary of the evidence item
// investigation_evidence.go adds when no log excerpt could be collected.
const containerLogAvailability = "Container log availability"

func hasEvidenceType(items []aianalysis.EvidenceItem, kind aianalysis.EvidenceType) bool {
	for _, item := range items {
		if item.Type == kind {
			return true
		}
	}
	return false
}

func logAvailabilityRef(items []aianalysis.EvidenceItem) int {
	for i, item := range items {
		if item.Summary == containerLogAvailability {
			return i + 1
		}
	}
	return 0
}

func evidenceRows(items []aianalysis.EvidenceItem, cited map[int]bool) []aiEvidenceRow {
	rows := make([]aiEvidenceRow, len(items))
	for i, item := range items {
		rows[i] = aiEvidenceRow{Index: i + 1, Type: string(item.Type), Summary: item.Summary, Heading: evidenceHeading(item), Details: item.Details, Cited: cited[i+1]}
	}
	return rows
}

// refList matches the reference list aianalysis appends to an incident
// decision's finding and action: " [1, 3]".
var refList = regexp.MustCompile(`^(?s)(.*\S)\s+(\[\d+(?:, \d+)*\])$`)

// splitEvidenceRefs separates a trailing reference list from text. The list
// is kept as text when any number is outside the request's evidence.
func splitEvidenceRefs(text string, total int) aiCitedText {
	m := refList.FindStringSubmatch(text)
	if m == nil {
		return aiCitedText{Text: text}
	}
	ids, ok := evidenceRefs(m[2], total)
	if !ok {
		return aiCitedText{Text: text}
	}
	return aiCitedText{Text: m[1], Refs: ids}
}

// evidenceRefs parses "[1, 3]". It fails unless every number names one of the
// total items.
func evidenceRefs(list string, total int) ([]int, bool) {
	inner, open := strings.CutPrefix(list, "[")
	inner, closed := strings.CutSuffix(inner, "]")
	if !open || !closed || inner == "" {
		return nil, false
	}
	var ids []int
	for _, part := range strings.Split(inner, ", ") {
		id, err := strconv.Atoi(part)
		if err != nil || id < 1 || id > total || part != strconv.Itoa(id) {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}
