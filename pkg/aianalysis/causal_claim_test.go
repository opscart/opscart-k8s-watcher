package aianalysis

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// killing is a kubelet event that names the probe it restarted a container for.
func killing(container string) EvidenceItem {
	return EvidenceItem{Type: EvidenceEvent, Summary: "Pod event", EventContainer: container,
		Details: "reason=Killing; observed_at=2026-12-21T02:00:00Z; kubelet_restart_trigger=startup_probe_failure; count=9"}
}

func requestWith(items ...EvidenceItem) AnalysisRequest {
	req := safetyRequest(windowLog)
	req.Evidence = append(req.Evidence, items...)
	return req
}

func observed(details string) EvidenceItem {
	return EvidenceItem{Type: EvidenceObservation, Summary: "Target container runtime observation", Details: details}
}

// A cause no evidence records is taken out with its connective; clauses that
// stand alone are kept word for word, and text without such a claim is
// unchanged.
func TestUnsupportedCauseIsRemoved(t *testing.T) {
	for text, want := range map[string]string{
		// participles and continuations after a complete clause
		"The job could not start because the lease is held by worker-1, causing the crash loop.":            "The job could not start because the lease is held by worker-1.",
		"The service rejects its configuration, which leads to repeated restarts.":                          "The service rejects its configuration.",
		"The period is locked and has caused the container to exit.":                                        "The period is locked.",
		"The period is locked, so the pod never becomes ready.":                                             "The period is locked.",
		"The application rejects the snapshot, thereby preventing the pod from becoming ready.":             "The application rejects the snapshot.",
		"The startup probe returns HTTP 500 repeatedly, causing the application to crash with exit code 1.": "The startup probe returns HTTP 500 repeatedly.",
		"The window is closed. As a result, the container restarts.":                                        "The window is closed.",
		"The window is closed. This triggers the restarts.":                                                 "The window is closed.",
		// a cause after its effect
		"The container is in CrashLoopBackOff because the application reports that the window is closed, resulting in exit code 1.": "The container is in CrashLoopBackOff. The application reports that the window is closed.",
		"The container is in CrashLoopBackOff due to failing startup probes, with last exit code 1.":                                "The container is in CrashLoopBackOff.",
		"The restarts are caused by the closed window.":                                                                             "",
		"The closed window caused the restarts.":                                                                                    "",
		"The root cause is the closed window.":                                                                                      "",
		// the application's own cause, questions and plain facts
		"The job could not start because the lease is held by worker-1.":                         "The job could not start because the lease is held by worker-1.",
		"The application failed to open a tenant due to its archived state.":                     "The application failed to open a tenant due to its archived state.",
		"The container restarted 9 times and the application reports that the window is closed.": "The container restarted 9 times and the application reports that the window is closed.",
		"The evidence does not establish that the closed window caused the restarts.":            "The evidence does not establish that the closed window caused the restarts.",
		"Whether the closed window causes the restarts is open.":                                 "Whether the closed window causes the restarts is open.",
		"Check what is causing the startup probe to fail.":                                       "Check what is causing the startup probe to fail.",
	} {
		r := newKnownText(safetyRequest(windowLog)).reviewCauses(text)
		if r.Text != want || r.Removed != (want != text) || r.Hedged {
			t.Errorf("%q:\n got %q %v %v\nwant %q", text, r.Text, r.Removed, r.Hedged, want)
		}
	}
}

// A relation that evidence records is kept as the model wrote it, and only
// with that evidence, for that container.
func TestRecordedCauseIsKept(t *testing.T) {
	oom := observed("container=app; current_state=waiting; waiting_reason=CrashLoopBackOff; last_termination_reason=OOMKilled; last_termination_exit_code=137")
	image := observed("container=app; current_state=waiting; waiting_reason=ImagePullBackOff")
	ready := EvidenceItem{Type: EvidenceEvent, Summary: "Pod event", EventContainer: "app", Details: "reason=Unhealthy; probe=readiness; probe_http_status=503; count=4"}
	claim := EvidenceItem{Type: EvidenceEvent, Summary: "Pod event", EventContainer: "app", Details: "reason=FailedScheduling; scheduler_blocker=unbound_pvc; count=4"}
	for text, item := range map[string]EvidenceItem{
		"The startup probe failed, causing the kubelet to restart the container.": killing("app"),
		"The kubelet restarted the container because its startup probe failed.":   killing("app"),
		"The container was terminated because it exceeded its memory limit.":      oom,
		"The container cannot start because its image cannot be pulled.":          image,
		"The pod is not ready because its readiness probe fails.":                 ready,
		"The pod is pending because its claim is not bound.":                      claim,
	} {
		if r := newKnownText(requestWith(item)).reviewCauses(text); r.Text != text || r.Removed {
			t.Errorf("%q became %q", text, r.Text)
		}
		if r := newKnownText(safetyRequest(windowLog)).reviewCauses(text); !r.Removed {
			t.Errorf("%q was kept without its evidence", text)
		}
	}
	for text, items := range map[string][]EvidenceItem{
		"The startup probe failed, causing the kubelet to restart the container.":                      {killing("sidecar")}, // another container's event
		"The liveness probe failed, causing the kubelet to restart the container.":                     {killing("app")},
		"The closed window caused the startup probe to fail and the kubelet to restart the container.": {killing("app")},
		"The kubelet restarted the container because the settlement window is closed.":                 {killing("app")},
		"The startup probe failed, causing the application to exit with exit code 1.":                  {killing("app")},
		"The container was terminated because of a memory leak.":                                       {oom},
		"The kubelet killed the container because its startup probe failed.": {{Type: EvidenceLogExcerpt, Summary: "Selected sanitized container log excerpt", ContainerOutput: true,
			Details: "container=app\nreason=Killing; kubelet_restart_trigger=startup_probe_failure; observed_container_count=1"}}, // a log cannot record it
	} {
		if r := newKnownText(requestWith(items...)).reviewCauses(text); !r.Removed {
			t.Errorf("%q was kept", text)
		}
	}
	// An event that names no container supports a claim only in a pod with one.
	single := observed("pod_phase=Running; observed_container_count=1")
	const text = "The startup probe failed, causing the kubelet to restart the container."
	if newKnownText(requestWith(killing(""))).reviewCauses(text).Text == text || newKnownText(requestWith(killing(""), single)).reviewCauses(text).Text != text {
		t.Error("an unattributed event was not judged by the number of containers")
	}
}

// The displayed decision never states a cause next to the note that none is
// established, in any field, and keeps the parts that stand alone.
func TestDecisionDoesNotContradictItself(t *testing.T) {
	const check = "Check whether the settlement window is still closed."
	for name, tc := range map[string]struct {
		finding, action, verify, unresolved string
		wantFinding, wantAction, wantVerify string
		confidence                          Confidence
		notes                               int
	}{
		"trimmed finding": {"The settlement window is closed, causing the startup probe to fail and the container to restart.", check, goodVerify, "",
			"The settlement window is closed.", check, goodVerify, ConfidenceMedium, 1},
		"withheld finding, kept check": {"The restarts are caused by the closed settlement window.", check, goodVerify, "",
			"OpsCart withheld the AI's finding because it claimed a cause the evidence does not establish. Kubernetes reports container app waiting (CrashLoopBackOff), last exit code 1. The application's own report is evidence item 4.",
			check, goodVerify, ConfidenceLow, 0},
		"cause in the check": {windowFinding, "Check the settlement window, which causes the restarts.", goodVerify, "",
			windowFinding, "Check the settlement window.", goodVerify, ConfidenceHigh, 0},
		"cause in verification": {windowFinding, check, "The settlement window caused the crash loop.", "",
			windowFinding, check, defaultVerify, ConfidenceHigh, 0},
		"cause in the open question": {windowFinding, check, goodVerify, "The closed window causes the restarts but its owner is unknown.",
			windowFinding, check, goodVerify, ConfidenceHigh, 0},
		"possible cause": {"The settlement window is closed, possibly causing the restarts.", check, goodVerify, "",
			"The settlement window is closed, possibly causing the restarts.", check, goodVerify, ConfidenceLow, 1},
	} {
		d := safetyDecision("next_check", tc.finding, tc.action, tc.verify)
		d["unresolved"] = tc.unresolved
		got, err := decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.HasPrefix(got.Summary, tc.wantFinding+" [") || !strings.HasPrefix(got.Recommendations[0].Action, tc.wantAction+" [") ||
			got.Recommendations[0].Rationale != tc.wantVerify || got.Confidence != tc.confidence || len(got.MissingEvidence) != tc.notes {
			t.Errorf("%s: %s", name, mustJSON(t, got))
		}
	}
	_, err := decodeIncidentDecision(goldenRaw(t, safetyDecision("remediation", "The restarts are caused by the closed settlement window.", "Restart the pod.", goodVerify)), safetyRequest(windowLog))
	assertFailure(t, err, FailureInvalidOutput, "claimed a cause the evidence does not establish")
}

// Citations are completed from the evidence, never invented, and an answer
// that ignores the application's report says so.
func TestCitationsAreCompleted(t *testing.T) {
	d := safetyDecision("next_check", "The container waits in CrashLoopBackOff.", "Check the response of /actuator/health on port 8080.", goodVerify)
	got, err := decodeIncidentDecision(goldenRaw(t, d), safetyRequest(windowLog))
	if err != nil || !strings.HasSuffix(got.Recommendations[0].Action, " [1, 2]") ||
		!slices.ContainsFunc(got.MissingEvidence, func(s string) bool { return strings.Contains(s, "evidence item 4") }) {
		t.Errorf("%s, %v", mustJSON(t, got), err)
	}
	got, err = decodeIncidentDecision(goldenRaw(t, safetyDecision("next_check", windowFinding, "Check whether the window is still closed.", goodVerify)), safetyRequest(windowLog))
	if err != nil || !strings.HasSuffix(got.Summary, " [1, 3, 4]") || len(got.MissingEvidence) != 0 {
		t.Errorf("%s, %v", mustJSON(t, got), err)
	}
}
