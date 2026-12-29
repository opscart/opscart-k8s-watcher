package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func factValues(facts []statusFact) string {
	var out []string
	for _, f := range facts {
		out = append(out, f.Value+":"+f.Tone)
	}
	return strings.Join(out, " | ")
}

// The strip states what Kubernetes reports; what it does not report is never
// shown as zero, ready or healthy.
func TestInvestigationStatusFacts(t *testing.T) {
	page := func(o *containerObservation, kind string, healthy, total int) investigationPageData {
		return investigationPageData{Namespace: "shop", PodName: "api-1", OwnerKind: kind, OwnerName: "api", BlastHealthy: healthy, BlastTotal: total, Observation: o}
	}
	for name, tc := range map[string]struct {
		data investigationPageData
		want string
	}{
		"crash loop": {page(&containerObservation{Container: "app", StatusReported: true, State: "Waiting", LastExit: "2", Ready: "No", Restarts: 799}, "Deployment", 0, 1),
			"0/1 ready:bad | 799 restarts:warn | Exit code 2:bad | Not ready:warn"},
		"running after a kill": {page(&containerObservation{Container: "app", StatusReported: true, State: "Running", LastExit: "137", Ready: "Yes", Restarts: 1}, "Deployment", 2, 3),
			"2/3 ready:warn | 1 restart:warn | Last exit code 137:bad | Ready:good"},
		"never restarted, standalone": {page(&containerObservation{Container: "app", StatusReported: true, State: "Running", Ready: "No"}, "", 0, 0),
			"0 restarts: | Not ready:warn"},
		"status not reported": {page(&containerObservation{Container: "app"}, "", 0, 0), "Container status not reported:warn"},
		"no observation":      {page(nil, "", 0, 0), "Container status not reported:warn"},
	} {
		if got := factValues(tc.data.StatusFacts()); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
	if facts := (investigationPageData{NodeScoped: true}).StatusFacts(); facts != nil {
		t.Errorf("a node page has pod facts: %v", facts)
	}
}

// The AI tab reads no cluster: its strip is the latest scan's record, and is
// absent where the scan recorded none.
func TestScanStatusFacts(t *testing.T) {
	srv, _, _ := investigationBrowserFixture(t)
	scan := srv.getState("east").scan
	issue := warRoomIssue{Type: "crash_loop", Namespace: "payments", Resource: invCheckout, Container: "app"}
	if facts := scanStatusFacts(scan, issue); facts != nil {
		t.Fatalf("facts without scan evidence: %v", facts)
	}
	invPublishAIEvidence(scan, "")
	facts := scanStatusFacts(scan, issue)
	if got := factValues(facts); got != "12 restarts:warn | Last exit code 1:bad | Not ready:warn" {
		t.Fatalf("facts %s", got)
	}
	for _, f := range facts {
		if !strings.HasSuffix(f.About, "from the latest scan") {
			t.Errorf("%q does not name its source: %q", f.Value, f.About)
		}
	}
	issue.Resource = "gone"
	if facts := scanStatusFacts(scan, issue); facts != nil {
		t.Errorf("facts for an unknown pod: %v", facts)
	}
}

// Every event the page read stays reachable, in order: the most recent in
// view, the rest behind one control that says how many there are.
func TestInvestigationEventsAllReachable(t *testing.T) {
	event := func(i int, kind string) investigationEvent {
		return investigationEvent{Type: kind, Reason: fmt.Sprintf("Reason%02d", i), Age: "1 minute", Count: 1}
	}
	for _, tc := range []struct {
		name     string
		total    int
		warnings []int // positions, most recent first
		listed   []int
		control  string
	}{
		{"few events need no control", 4, []int{1}, []int{0, 1, 2, 3}, ""},
		{"normal events only", 14, nil, []int{0, 1, 2, 3}, "Show all 14 events"},
		{"older warnings behind normal events", 14, []int{6, 9, 12}, []int{0, 1, 2, 3, 6}, "Show all 14 events · 2 more warnings"},
		{"one older warning", 9, []int{8}, []int{0, 1, 2, 3, 8}, "Show all 9 events"},
		{"the only older event is a warning", 5, []int{4}, []int{0, 1, 2, 3, 4}, ""},
		{"a recent warning leaves an older one counted", 7, []int{2, 5}, []int{0, 1, 2, 3}, "Show all 7 events · 1 more warning"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []investigationEvent
			for i := range tc.total {
				kind := "Normal"
				if slices.Contains(tc.warnings, i) {
					kind = "Warning"
				}
				events = append(events, event(i, kind))
			}
			body := renderInvestigationBody(t, investigationPageData{Namespace: "default", PodName: "pod", Events: events})
			last := -1
			for i, e := range events {
				at := strings.Index(body, "<b>"+e.Reason+"</b>")
				if at <= last {
					t.Fatalf("%s is missing or out of order", e.Reason)
				}
				last = at
				row := body[strings.LastIndex(body[:at], "<tr"):at]
				if hidden := strings.Contains(row, "data-later hidden"); hidden == slices.Contains(tc.listed, i) {
					t.Errorf("%s hidden = %v", e.Reason, hidden)
				}
			}
			control := ""
			if _, rest, ok := strings.Cut(body, `id="inv-events-all"`); ok {
				_, rest, _ = strings.Cut(rest, ">")
				control, _, _ = strings.Cut(rest, "<")
			}
			if control != tc.control {
				t.Errorf("control %q, want %q", control, tc.control)
			}
		})
	}
}
