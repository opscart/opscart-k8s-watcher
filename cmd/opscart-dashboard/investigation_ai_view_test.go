package main

import (
	"reflect"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

func TestEvidenceReferencesAreBoundToTheSentRequest(t *testing.T) {
	cases := []struct {
		name, text string
		want       aiCitedText
	}{
		{"trailing list", "Spring startup failed. [1, 3]", aiCitedText{Text: "Spring startup failed.", Refs: []int{1, 3}}},
		{"single item", "Check the logs. [2]", aiCitedText{Text: "Check the logs.", Refs: []int{2}}},
		{"no list", "Check the logs.", aiCitedText{Text: "Check the logs."}},
		{"number outside the request", "Check the logs. [1, 9]", aiCitedText{Text: "Check the logs. [1, 9]"}},
		{"zero", "Check the logs. [0]", aiCitedText{Text: "Check the logs. [0]"}},
		{"non-canonical number", "Check the logs. [01]", aiCitedText{Text: "Check the logs. [01]"}},
		{"list not at the end", "[1] Check the logs.", aiCitedText{Text: "[1] Check the logs."}},
		{"list only", "[1]", aiCitedText{Text: "[1]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := splitEvidenceRefs(c.text, 3); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("splitEvidenceRefs(%q) = %#v, want %#v", c.text, got, c.want)
			}
		})
	}
}

func TestIncidentResultMarksOnlyCitedEvidence(t *testing.T) {
	evidence := []aianalysis.EvidenceItem{
		{Type: aianalysis.EvidenceObservation, Summary: "Selected issue identity"},
		{Type: aianalysis.EvidenceMetric, Summary: "Observed pod counts"},
		{Type: aianalysis.EvidenceObservation, Summary: containerLogAvailability, Details: "source_unavailable=log_reads_disabled"},
	}
	data := investigationAIPageData{
		Status: "GENERATED", IncidentResult: true, GenerationEvidence: evidence,
		Result: &aianalysis.AnalysisResponse{
			Summary:         "The container exits after start. [1, 3]",
			ActionKind:      "next_check",
			Recommendations: []aianalysis.Recommendation{{Action: "Read the previous run's logs. [3]", Rationale: "The first error is visible."}},
			EvidenceUsed:    []string{"[1, 3]", "[3]", "[7]"},
		},
	}
	var cited []int
	for _, row := range data.UsedEvidence() {
		if row.Cited {
			cited = append(cited, row.Index)
		}
	}
	if !reflect.DeepEqual(cited, []int{1, 3}) || data.CitedCount() != 2 {
		t.Fatalf("cited = %v (count %d), want [1 3]", cited, data.CitedCount())
	}
	if f := data.Finding(); f.Text != "The container exits after start." || !reflect.DeepEqual(f.Refs, []int{1, 3}) {
		t.Fatalf("finding = %#v", f)
	}
	steps := data.Steps()
	if len(steps) != 1 || steps[0].Number != 1 || steps[0].Verify != "The first error is visible." || !reflect.DeepEqual(steps[0].Action.Refs, []int{3}) {
		t.Fatalf("steps = %#v", steps)
	}
	if data.Remediation() || data.ExcerptSent() || data.LogGapRef() != 3 {
		t.Fatalf("remediation=%v excerpt=%v gap=%d", data.Remediation(), data.ExcerptSent(), data.LogGapRef())
	}
	data.Result.ActionKind = "remediation"
	if !data.Remediation() {
		t.Fatal("remediation action kind not reported")
	}
}

func TestScanResultKeepsModelCitationsUnverified(t *testing.T) {
	data := investigationAIPageData{
		Status:             "GENERATED",
		GenerationEvidence: []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceMetric, Summary: "Observed pod counts"}},
		Result:             &aianalysis.AnalysisResponse{Summary: "Restarts continue. [1]", EvidenceUsed: []string{"[1]"}},
	}
	if f := data.Finding(); f.Text != "Restarts continue. [1]" || f.Refs != nil {
		t.Fatalf("scan finding = %#v", f)
	}
	if data.CitedCount() != 0 || data.Steps() != nil {
		t.Fatalf("scan result cited %d items, %d steps", data.CitedCount(), len(data.Steps()))
	}
}

func TestAIStatusLabelsAreReadable(t *testing.T) {
	for status, want := range map[string]string{
		"NOT_CONFIGURED": "Not configured", "NOT_GENERATED": "Not generated", "GENERATING": "Generating",
		"GENERATED": "Generated", "STALE": "Stale", "ERROR": "Failed",
	} {
		if got := (investigationAIPageData{Status: status}).StatusLabel(); got != want {
			t.Errorf("StatusLabel(%s) = %q, want %q", status, got, want)
		}
	}
}
