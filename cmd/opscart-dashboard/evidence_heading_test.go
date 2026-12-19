package main

import (
	"reflect"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

func eventEvidence(details string) aianalysis.EvidenceItem {
	return aianalysis.EvidenceItem{Type: aianalysis.EvidenceEvent, Summary: "Pod event", Details: details}
}

func TestEvidenceHeadingUsesStructuredEventFields(t *testing.T) {
	cases := []struct{ name, details, want string }{
		{"startup probe", "reason=Unhealthy; probe=startup; probe_http_status=500; count=2", "Unhealthy · Startup probe HTTP 500"},
		{"liveness probe", "reason=Unhealthy; probe=liveness; probe_http_status=404; count=1", "Unhealthy · Liveness probe HTTP 404"},
		{"backoff", "reason=BackOff; count=9", "BackOff · Container restart backoff"},
		{"killing", "reason=Killing; count=1", "Killing · Container termination"},
		{"killing after probe", "reason=Killing; kubelet_restart_trigger=liveness_probe_failure; count=1", "Killing · Container termination after liveness probe failure"},
		{"unbound claim", "reason=FailedScheduling; scheduler_blocker=unbound_pvc; count=3", "FailedScheduling · Unbound PersistentVolumeClaim"},
		{"unhealthy without probe status", "reason=Unhealthy; count=1", "Unhealthy"},
		{"other reason", "reason=FailedMount; count=1", "FailedMount"},
		{"no reason falls back", "count=1", "Pod event"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := evidenceHeading(eventEvidence(c.details)); got != c.want {
				t.Fatalf("heading = %q, want %q", got, c.want)
			}
		})
	}
}

func TestEvidenceHeadingLeavesOtherEvidenceUnchanged(t *testing.T) {
	for _, item := range []aianalysis.EvidenceItem{
		{Type: aianalysis.EvidenceObservation, Summary: "Pod event", Details: "reason=BackOff"},
		{Type: aianalysis.EvidenceEvent, Summary: "Warning Event observation", Details: "reason=BackOff"},
	} {
		if got := evidenceHeading(item); got != item.Summary {
			t.Fatalf("heading for %q = %q, want the summary", item.Summary, got)
		}
	}
}

func TestDistinctEventsKeepNumberingCitationsAndPayload(t *testing.T) {
	evidence := []aianalysis.EvidenceItem{
		{Type: aianalysis.EvidenceObservation, Summary: "Selected issue identity"},
		eventEvidence("reason=Unhealthy; probe=startup; probe_http_status=500; count=1"),
		eventEvidence("reason=Unhealthy; probe=liveness; probe_http_status=404; count=1"),
		eventEvidence("reason=BackOff; count=4"),
	}
	original := append([]aianalysis.EvidenceItem(nil), evidence...)
	data := investigationAIPageData{
		Status: "GENERATED", IncidentResult: true, GenerationEvidence: evidence,
		Result: &aianalysis.AnalysisResponse{Summary: "Probes fail. [2, 4]", EvidenceUsed: []string{"[2, 4]"}},
	}
	var got []string
	var cited []int
	for _, row := range data.UsedEvidence() {
		got = append(got, row.Heading)
		if row.Summary != original[row.Index-1].Summary || row.Details != original[row.Index-1].Details {
			t.Fatalf("row %d changed the evidence it displays: %#v", row.Index, row)
		}
		if row.Cited {
			cited = append(cited, row.Index)
		}
	}
	want := []string{"Selected issue identity", "Unhealthy · Startup probe HTTP 500", "Unhealthy · Liveness probe HTTP 404", "BackOff · Container restart backoff"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("headings = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(cited, []int{2, 4}) {
		t.Fatalf("cited = %v, want [2 4]", cited)
	}
	if !reflect.DeepEqual(evidence, original) {
		t.Fatal("presenting evidence modified the provider evidence")
	}
	if f := data.Finding(); !reflect.DeepEqual(f.Refs, []int{2, 4}) {
		t.Fatalf("finding refs = %v", f.Refs)
	}
}

func TestPreviewItemsCarryHeadingBesideUnchangedSummary(t *testing.T) {
	item := eventEvidence("reason=BackOff; count=4")
	preview := evidencePreviewItem{Index: 1, Type: string(item.Type), Summary: item.Summary, Heading: evidenceHeading(item), Details: item.Details}
	if preview.Summary != "Pod event" || preview.Heading != "BackOff · Container restart backoff" {
		t.Fatalf("preview item = %#v", preview)
	}
}
