package main

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
)

// A standalone pod deleted and recreated under the same name keeps one
// incident record (its Pod-scope key is the name), but nothing observed for
// the old incarnation (UID) may be presented as current for the new one:
// not its AI result, preview snapshot, events or failure evidence.

const (
	replacedPod   = "trace-lab"
	uidA          = "aaa-uid"
	uidB          = "bbb-uid"
	oldEventNotes = "back-off restarting failed container of the previous incarnation"
)

func incarnation(uid string, age time.Duration) *corev1.Pod {
	p := idCrashLoopPod(replacedPod)
	p.UID = types.UID(uid)
	p.CreationTimestamp = metav1.NewTime(time.Now().Add(-age))
	return p
}

// incarnationEvent is a Warning event Kubernetes still lists for uid after
// that pod is gone (events outlive their pod).
func incarnationEvent(uid, message string) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Namespace: idNamespace, Name: "ev-" + uid},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: idNamespace, Name: replacedPod,
			UID: types.UID(uid)},
		Type: corev1.EventTypeWarning, Reason: "BackOff", Message: message, Count: 7,
		LastTimestamp: metav1.NewTime(time.Now().Add(-time.Minute)),
	}
}

func incarnationScan(t *testing.T, pods []*corev1.Pod, events ...*corev1.Event) *clusterScan {
	t.Helper()
	// Every pass observes events (one for an unrelated pod), so the AI
	// evidence reports them observed rather than unavailable.
	other := incarnationEvent("other-uid", "unrelated")
	other.Name, other.InvolvedObject.Name = "ev-other", "other-pod"
	return snapshotScan(t, clusterstate.ClusterResources{Pods: pods, PodWarningEvents: append([]*corev1.Event{other}, events...)})
}

// resolveAbsence records passes without the pod until its incident
// resolves. aged moves the resolution past the flap absorption window, so
// a reappearance opens a new episode instead of undoing the resolution.
func (h *identityHarness) resolveAbsence(t *testing.T, aged bool) {
	t.Helper()
	empty := incarnationScan(t, nil)
	h.publish(t, empty)
	raw, err := sql.Open("sqlite", h.path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(`UPDATE incidents SET absent_since = absent_since - 3600 WHERE cluster = ?`, idCluster); err != nil {
		t.Fatal(err)
	}
	h.publish(t, empty)
	if aged {
		if _, err := raw.Exec(`UPDATE incident_events SET occurred_at = occurred_at - 7200
			WHERE incident_id IN (SELECT id FROM incidents WHERE cluster = ?)`, idCluster); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStandalonePodReplacementIsolatesIncarnations(t *testing.T) {
	podKey := store.PodFingerprint(idNamespace, replacedPod, store.IssueCrashLoop)
	for _, tc := range []struct {
		name     string
		resolved bool // A's incident resolves before B appears
		aged     bool // ... beyond the flap absorption window
		episodes int  // episode boundaries (RESOLVED, REOPENED) B's pass leaves
	}{
		{"immediate replacement", false, false, 0},
		{"replacement within the flap window after resolution", true, false, 0},
		{"replacement after resolution", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newIdentityHarness(t)
			// A's and B's stable AI evidence is identical: restart counts and
			// ages are excluded from it by design, and A's leftover event is
			// not attributed to B.
			scanA := incarnationScan(t, []*corev1.Pod{incarnation(uidA, 72*time.Hour)})
			h.publish(t, scanA)
			before, _ := h.db.GetIncidentHistory(idCluster, podKey)
			selA := h.selection(t, scanA, replacedPod)
			if body := h.analyze(t, selA.Selector, false); h.provider.callCount() != 1 {
				t.Fatalf("A not analyzed: %s", body)
			}
			captureA, err := captureWarRoomAIEvidence(scanA, idCluster, h.db, selA)
			if err != nil {
				t.Fatal(err)
			}
			previewA := &evidenceSnapshot{podUID: previewPodUID(scanA, captureA), baseRequest: captureA.Request}

			if tc.resolved {
				h.resolveAbsence(t, tc.aged)
			}
			// B replaces A under the same name. A's event is still listed.
			scanB := incarnationScan(t, []*corev1.Pod{incarnation(uidB, 2*time.Minute)}, incarnationEvent(uidA, oldEventNotes))
			h.publish(t, scanB)
			selB := h.selection(t, scanB, replacedPod)
			captureB, err := captureWarRoomAIEvidence(scanB, idCluster, h.db, selB)
			if err != nil {
				t.Fatal(err)
			}

			t.Run("incident continuity and episode boundary", func(t *testing.T) {
				after, err := h.db.GetIncidentHistory(idCluster, podKey)
				if err != nil || after == nil || after.Status != "active" || !after.FirstSeen.Equal(before.FirstSeen) {
					t.Fatalf("record = %+v, %v; want the same active record", after, err)
				}
				events, _ := h.db.GetIncidentTimeline(idCluster, podKey)
				if countIncidentEvents(events, "RESOLVED") != tc.episodes || countIncidentEvents(events, "REOPENED") != tc.episodes {
					t.Fatalf("journal %+v; want %d episode boundaries", events, tc.episodes)
				}
				if captureB.Request.ReopenCount != tc.episodes || !captureB.Request.FirstDetected.Equal(captureA.Request.FirstDetected) {
					t.Fatalf("AI episode = %d since %v, want %d since %v", captureB.Request.ReopenCount, captureB.Request.FirstDetected,
						tc.episodes, captureA.Request.FirstDetected)
				}
			})

			t.Run("AI selector is shared, cached result is not current", func(t *testing.T) {
				if selB.Selector != selA.Selector {
					t.Fatal("selector changed: deep links to the record would break")
				}
				if body := h.analyze(t, selB.Selector, false); strings.Contains(body, `"status":"cached"`) || h.provider.callCount() != 1 {
					t.Fatalf("A's analysis offered as current for B: %s (calls %d)", body, h.provider.callCount())
				}
				page := h.srv.buildInvestigationAIPageData(scanB, idCluster, selB.Selector, "")
				if page.Status != "STALE" || !strings.Contains(page.StaleReason, "pod was replaced") {
					t.Fatalf("A's analysis on B's page = %s (%s), want stale", page.Status, page.StaleReason)
				}
				h.analyze(t, selB.Selector, true)
				if h.provider.callCount() != 2 || strings.Contains(requestText(h.provider.lastRequest()), oldEventNotes) {
					t.Fatalf("B's analysis: calls %d, request carries A's event: %v", h.provider.callCount(),
						strings.Contains(requestText(h.provider.lastRequest()), oldEventNotes))
				}
				if page := h.srv.buildInvestigationAIPageData(scanB, idCluster, selB.Selector, ""); page.Status != "GENERATED" {
					t.Fatalf("B's own analysis = %s", page.Status)
				}
			})

			t.Run("preview snapshot and pod evidence are bound to the UID", func(t *testing.T) {
				if !previewA.matches(scanA, captureA) || previewA.matches(scanB, captureB) {
					t.Fatal("A's evidence preview matches B")
				}
				if previewPodUID(scanB, captureB) != uidB || strings.Contains(requestText(captureB.Request), oldEventNotes) {
					t.Fatal("B's AI evidence is not B's")
				}
			})

			t.Run("deep link opens the current incarnation without A's evidence", func(t *testing.T) {
				client := fake.NewSimpleClientset(incarnation(uidB, 2*time.Minute), incarnationEvent(uidA, oldEventNotes))
				h.srv.kubeClientFor = func(string, *apiCounters) (kubernetes.Interface, error) { return client, nil }
				incidents, _, err := h.db.QueryRegistryIncidents(store.RegistryQuery{Clusters: []string{idCluster}})
				if err != nil {
					t.Fatal(err)
				}
				var href string
				for _, inc := range incidents {
					if inc.Fingerprint == podKey {
						href = incidentInvestigateHref(inc)
					}
				}
				if !strings.Contains(href, "pod="+replacedPod) {
					t.Fatalf("deep link = %q", href)
				}
				body := investigate(t, h.srv, href)
				if strings.Contains(body, oldEventNotes) {
					t.Fatal("A's event shown as current evidence for B")
				}
				if !strings.Contains(body, scopeRow("Tracking", "Pod scoped")) || strings.Contains(body, scopeRow("Pod age", "3 days")) {
					t.Fatal("page does not describe the current incarnation")
				}
			})
		})
	}
}

func requestText(r aianalysis.AnalysisRequest) string {
	encoded, _ := json.Marshal(r)
	return string(encoded)
}

func countIncidentEvents(events []store.IncidentEvent, eventType string) int {
	n := 0
	for _, e := range events {
		if e.EventType == eventType {
			n++
		}
	}
	return n
}
