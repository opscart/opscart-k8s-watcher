package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

func reviewItem(i int, kind aianalysis.EvidenceType, summary, details string) evidencePreviewItem {
	return evidencePreviewItem{Index: i, Type: string(kind), Summary: summary, Details: details}
}

var allowExcerpts = reviewPolicy{Incident: true, Excerpts: true, LogReads: true}

// The review groups a request for reading. Every item appears once, under
// the number it is sent with, and nothing about the request changes.
func TestEvidenceReviewGroupsItems(t *testing.T) {
	items := []evidencePreviewItem{
		reviewItem(1, aianalysis.EvidenceObservation, "Selected issue identity", "a=b"),
		reviewItem(2, aianalysis.EvidenceEvent, "BackOff", "count=3"),
		reviewItem(3, aianalysis.EvidenceConfiguration, "Probes", "readiness=http"),
		reviewItem(4, aianalysis.EvidenceMetric, "Restarts", "restarts=3"),
		reviewItem(5, aianalysis.EvidenceLogExcerpt, "Excerpt", "container=app; run=previous\nERROR failed"),
		reviewItem(6, aianalysis.EvidenceType("future"), "Something new", "x=y"),
	}
	before := append([]evidencePreviewItem(nil), items...)
	r := newEvidenceReview(items, aianalysis.RequestPreview{Summary: "Provider openai\nCluster [CLUSTER_AB] · Namespace shop"}, investigationFocus{}, allowExcerpts)
	got := map[string][]int{}
	var order []string
	for _, g := range r.Groups {
		order = append(order, g.Label)
		got[g.Label] = g.Indexes
	}
	want := map[string][]int{"Application log excerpt": {5}, "Workload & container state": {1, 4}, "Configuration & probes": {3}, "Events": {2}, "Other evidence": {6}}
	if !reflect.DeepEqual(got, want) || order[0] != "Application log excerpt" {
		t.Fatalf("groups %v in order %v", got, order)
	}
	if !r.Excerpt || r.Container != "app" || r.Run != "previous" || !r.Masked || r.Warning != "" ||
		!strings.Contains(r.LogTitle, "excerpt included") || !strings.Contains(r.LogText, "sensitive data") {
		t.Fatalf("review %+v", r)
	}
	if !reflect.DeepEqual(items, before) {
		t.Fatal("the review changed the request's items")
	}
}

// A review names the mode its request was made in, and says what a partial
// identifier reveals.
func TestEvidenceReviewNamesTheMode(t *testing.T) {
	for mode, want := range map[aianalysis.DisclosureMode]string{aianalysis.DisclosureStrict: "Strict", aianalysis.DisclosureBalanced: "Balanced"} {
		h := newEvidenceHarness(t, stampedLog(balancedLog))
		h.srv.disclosureMode = mode
		p := h.preview(t)
		if p.Review.Mode != want || strings.Contains(p.Review.ModeText, "may allow reidentification") != (mode == aianalysis.DisclosureBalanced) {
			t.Errorf("%s: %q %q", mode, p.Review.Mode, p.Review.ModeText)
		}
		snapshot, ok := h.srv.evidenceSnapshots().get(p.SnapshotID, "prod", h.selector)
		if !ok {
			t.Fatal("missing snapshot")
		}
		page := investigationAIPageData{Previewed: newPreviewedEvidence(snapshot)}
		if got := page.Review().Mode; got != want {
			t.Errorf("%s: the page says %q", mode, got)
		}
	}
}

// A missing excerpt is worded from the reason the collector recorded, and an
// unknown reason is not guessed.
func TestEvidenceReviewStatesLogGap(t *testing.T) {
	const only = "The provider will only see Kubernetes evidence."
	for _, tc := range []struct{ details, want string }{
		{"observed=empty_log_stream", "produced no log output"},
		{"observed=no_shareable_diagnostic_excerpt", "no diagnostic excerpt in it that it can share"},
		{"observed=failures_followed_by_success_or_handled", "followed by a matching success or was handled"},
		{"observed=only_isolated_failures_in_ready_container", "only if you choose the container and run"},
		{"source_unavailable=log_reads_disabled", "reads are disabled"},
		{"source_unavailable=access_denied", "denied OpsCart access"},
		{"source_unavailable=timed_out", "could not be collected"},
		{"source_unavailable=log_not_retained", "no longer retains"},
		{"source_unavailable=current_run_not_running", "no run with a log"},
		{"source_unavailable=run_unknown", "could not determine which container run"},
		{"source_unavailable=something_new", only},
	} {
		items := []evidencePreviewItem{reviewItem(1, aianalysis.EvidenceObservation, "Identity", "a=b"),
			reviewItem(2, aianalysis.EvidenceObservation, containerLogAvailability, tc.details)}
		r := newEvidenceReview(items, aianalysis.RequestPreview{}, investigationFocus{Container: "app", Run: "previous"}, allowExcerpts)
		if r.Excerpt || r.LogTitle != "No application log excerpt included" || !strings.Contains(r.LogText, tc.want) ||
			!strings.Contains(r.LogText, only) || !strings.Contains(r.LogText, "Item [2] records why.") {
			t.Errorf("%s: %q %q", tc.details, r.LogTitle, r.LogText)
		}
		if tc.want == only && !strings.HasPrefix(r.LogText, only) {
			t.Errorf("%s: a reason was invented: %q", tc.details, r.LogText)
		}
	}
	for name, tc := range map[string]struct {
		policy reviewPolicy
		want   string
	}{
		"scan only":   {reviewPolicy{LogReads: true}, "published scan"},
		"sharing off": {reviewPolicy{Incident: true, LogReads: true}, "off by server policy"},
		"reads off":   {reviewPolicy{Incident: true}, "log reads are disabled"},
	} {
		if r := newEvidenceReview(nil, aianalysis.RequestPreview{}, investigationFocus{}, tc.policy); r.Excerpt || !strings.Contains(r.LogText, tc.want) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// The destination card never claims masking the request does not show.
func TestEvidenceReviewDestinationNotes(t *testing.T) {
	r := newEvidenceReview(nil, aianalysis.RequestPreview{Summary: "Warning — plain HTTP\nCluster east · Namespace shop"}, investigationFocus{}, allowExcerpts)
	if r.Masked || r.Warning != "Warning — plain HTTP" {
		t.Fatalf("review %+v", r)
	}
}

// An excerpt of an exit status is not offered as an account of the failure.
func TestEvidenceReviewNamesAnOutcomeOnlyExcerpt(t *testing.T) {
	for observed, want := range map[string]bool{"": false, "; observed=exit_status_only": true} {
		items := []evidencePreviewItem{reviewItem(1, aianalysis.EvidenceLogExcerpt, "Selected sanitized container log excerpt", "container=app; run=previous; observed_restart_count=5"+observed+"\nexited with code 2")}
		r := newEvidenceReview(items, aianalysis.RequestPreview{}, investigationFocus{}, reviewPolicy{Incident: true, Excerpts: true, LogReads: true})
		if got := strings.Contains(r.LogText, "holds no failure that explains why"); got != want || !r.Excerpt {
			t.Errorf("%q: %q", observed, r.LogText)
		}
	}
}
