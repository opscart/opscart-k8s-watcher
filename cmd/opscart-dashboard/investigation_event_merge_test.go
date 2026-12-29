package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestIncidentEventMerge(t *testing.T) {
	for _, mode := range []string{"preview", "direct"} {
		t.Run(mode, func(t *testing.T) {
			scan, db, p := aiLogSignalsCrashFixture("prod", 1, true, false, 0)
			a := invEvent(p.Name, "app", "Warning", "BackOff", "Back-off", 2457, time.Minute)
			b := invEvent(p.Name, "app", "Warning", "Unhealthy", "Liveness probe failed: HTTP probe failed with statuscode: 404", 898, 20*time.Minute)
			a.UID, b.UID = "private-event-a", "private-event-b"
			events := []*corev1.Event{a, b}
			for _, e := range events {
				e.Namespace = p.Namespace
				e.InvolvedObject.UID = p.UID
				e.InvolvedObject.Namespace = p.Namespace
			}
			scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{p}, events, true, true, time.Now())
			h := newEvidenceHarnessFor(t, scan, db, p, "")
			b.Series = &corev1.EventSeries{Count: 899, LastObservedTime: metav1.NewMicroTime(time.Now())}
			for _, e := range events {
				if _, err := h.client.CoreV1().Events(p.Namespace).Create(context.Background(), e, metav1.CreateOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			var pv evidencePreviewResponse
			if mode == "preview" {
				pv = h.preview(t)
			} else {
				h.srv.logTransmission = aianalysis.LogTransmissionOff
			}
			if r := h.investigate(pv.SnapshotID); r.Code != http.StatusOK || h.provider.calls != 1 {
				t.Fatalf("status %d, calls %d", r.Code, h.provider.calls)
			}
			req := h.provider.requests[0]
			if mode == "preview" {
				if len(pv.Items) != len(req.Evidence) {
					t.Fatal("preview count differs")
				}
				disclosure, err := aianalysis.PreviewRequest(h.provider, req)
				if err != nil || disclosure != pv.Disclosure {
					t.Fatal("request differs from disclosure")
				}
			}
			var details []string
			for i, item := range req.Evidence {
				if mode == "preview" {
					got := pv.Items[i]
					if got.Index != i+1 || got.Details != item.Details || got.Summary != item.Summary || got.Type != string(item.Type) {
						t.Fatalf("citation %d differs", i+1)
					}
				}
				if item.Type == aianalysis.EvidenceEvent {
					details = append(details, item.Details)
				}
			}
			all := strings.Join(details, "\n")
			if len(details) != 2 || !strings.Contains(all, "probe=liveness; probe_http_status=404; count=899") || !strings.Contains(all, "count=2457") {
				t.Fatalf("events: %s", all)
			}
			encoded, err := json.Marshal([]any{pv, req})
			if err != nil || strings.Contains(string(encoded), "private-event-") {
				t.Fatal("event identity must stay local")
			}
		})
	}
}

func TestIncidentEventMergeIdentity(t *testing.T) {
	_, _, p := aiLogSignalsCrashFixture("prod", 1, true, false, 0)
	e := invEvent(p.Name, "app", "Warning", "Unhealthy", "probe", 2, time.Minute)
	e.Namespace = p.Namespace
	e.InvolvedObject.Namespace = p.Namespace
	e.InvolvedObject.UID = p.UID
	old := e.DeepCopy()
	old.InvolvedObject.UID = "previous-pod"
	index := buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{p}, []*corev1.Event{e, old}, true, true, time.Now())
	pod := index.pods[p.Namespace+"/"+p.Name]
	if pod.warningEventCount != 1 || len(pod.warningEvents) != 1 {
		t.Fatal("replaced pod warning retained")
	}
	key := pod.warningEvents[0].eventKey
	if key == "" {
		t.Fatal("missing identity")
	}
	base := []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceEvent, PodEventKey: key, Details: "scan"}}
	for _, id := range []string{"", "different-event", key} {
		live := []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceEvent, PodEventKey: id, Details: "live"}}
		got := mergeIncidentEvidence(base, live)
		want := 2
		if id == key {
			want = 1
		}
		if len(got) != want || got[len(got)-1].Details != "live" {
			t.Fatalf("wrong merge for %q", id)
		}
	}
	if got := mergeIncidentEvidence(base, nil); len(got) != 1 || got[0].Details != "scan" {
		t.Fatal("lost scan fallback")
	}
	if podEventKey(e, "") != "" || podEventKey(old, string(p.UID)) != "" {
		t.Fatal("unbound event received key")
	}
	e.UID = ""
	if podEventKey(e, string(p.UID)) != "" {
		t.Fatal("missing event UID received key")
	}
}
