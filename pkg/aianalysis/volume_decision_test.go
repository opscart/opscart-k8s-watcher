package aianalysis

import (
	"strings"
	"testing"
	"time"
)

func volumeRequest(workload, pod, ns, claim, lookup string) AnalysisRequest {
	return AnalysisRequest{
		IncidentInvestigation: true, Cluster: "c1", Namespace: ns, ResourceKind: "Pod", ResourceName: workload,
		IssueType: "pod_startup_blocked", Severity: "critical", FirstDetected: time.Unix(0, 0).UTC(),
		Evidence: []EvidenceItem{
			{Type: EvidenceObservation, Summary: "Pod phase", Details: "phase=Pending"},
			{Type: EvidenceEvent, Summary: "Pod event", Details: "reason=FailedScheduling; count=4"},
			{Type: EvidenceObservation, Summary: pvcLookupSummary, Details: "pod=" + pod + "; claim=" + claim + "; source_unavailable=" + lookup},
		},
	}
}

func volumeDecision(finding, action, verify string) map[string]any {
	return map[string]any{"finding": finding, "finding_sources": []int{2}, "action_kind": "remediation", "action": action, "action_sources": []int{3}, "verify": verify, "confidence": "high"}
}

func assertDisplayed(t *testing.T, got *AnalysisResponse, finding, action, verify string) {
	t.Helper()
	if got.ActionKind != "next_check" || len(got.Recommendations) != 1 {
		t.Fatalf("kind=%q recommendations=%d", got.ActionKind, len(got.Recommendations))
	}
	if got.Summary != finding || got.Recommendations[0].Action != action || got.Recommendations[0].Rationale != verify {
		t.Errorf("displayed\nfinding: %q\naction:  %q\nverify:  %q", got.Summary, got.Recommendations[0].Action, got.Recommendations[0].Rationale)
	}
}

func TestMissingClaimReplaysBecomeReleaseManifestCheck(t *testing.T) {
	req := volumeRequest("missing-pvc-lab", "missing-pvc-lab", "opscart-ai-lab", "opscart-lab-absent-data", "not_found")
	for name, decision := range map[string]map[string]any{
		"create_claim": volumeDecision("The claim is missing, so the pod cannot schedule.", "Create PVC opscart-lab-absent-data in opscart-ai-lab.", "The PVC is Bound."),
		"switch_claim": volumeDecision("The pod references a nonexistent claim.", "Edit the pod to use the existing claim shared-data.", "The pod is Running."),
	} {
		t.Run(name, func(t *testing.T) {
			assertDisplayed(t, analyzeRouteDecision(t, req, decision),
				"Pod missing-pvc-lab in namespace opscart-ai-lab is unscheduled, and its lookup of claim opscart-lab-absent-data returned not found. [2, 3]",
				"Compare the pod's claimName opscart-lab-absent-data with the intended release manifest; if it matches, check how the release provisions or references that claim. [3]",
				"The pod references the intended claim in namespace opscart-ai-lab and reports PodScheduled=True.")
		})
	}
}

func TestDeniedClaimLookupLeavesExistenceUnknown(t *testing.T) {
	req := volumeRequest("reports-batch", "reports-batch-7f9c-x2", "team-b", "reports-scratch", "access_denied")
	got := analyzeRouteDecision(t, req, volumeDecision("The claim does not exist.", "Create the claim reports-scratch.", "Pod runs."))
	assertDisplayed(t, got,
		"Pod reports-batch-7f9c-x2 in namespace team-b is unscheduled, and the existence of claim reports-scratch is unknown because its lookup was denied. [2, 3]",
		"Ask an operator with existing read access to verify whether claim reports-scratch exists in namespace team-b. [3]",
		"The pod references the intended claim in namespace team-b and reports PodScheduled=True.")
	if strings.Contains(strings.ToLower(got.Summary), "not found") || strings.Contains(strings.ToLower(got.Summary), "missing") {
		t.Error("denied lookup must not assert absence")
	}
}

func TestDeniedLookupWithAbsenceEvidenceIsAbsent(t *testing.T) {
	req := volumeRequest("w", "p1", "ns1", "data", "access_denied")
	req.Evidence = append(req.Evidence, EvidenceItem{Type: EvidenceObservation, Summary: pvcLookupSummary, Details: "pod=p1; claim=data; source_unavailable=not_found"})
	got := analyzeRouteDecision(t, req, volumeDecision("x", "Create it.", "ok"))
	if !strings.Contains(got.Summary, "returned not found") {
		t.Errorf("finding %q", got.Summary)
	}
}

func TestVolumeReviewDoesNotEngageWithoutItsEvidence(t *testing.T) {
	decision := volumeDecision("The pod waits.", "Inspect the scheduler.", "Ready.")
	present := volumeRequest("w", "p1", "ns1", "data", "not_found")
	present.Evidence = append(present.Evidence, EvidenceItem{Type: EvidenceConfiguration, Summary: pvcLookupSummary, Details: "pod=p1; claim=data; phase=Pending"})
	noScheduling := volumeRequest("w", "p1", "ns1", "data", "not_found")
	noScheduling.Evidence[1].Details = "reason=Unhealthy"
	for name, req := range map[string]AnalysisRequest{"claim_read": present, "no_scheduling_evidence": noScheduling} {
		t.Run(name, func(t *testing.T) {
			got := analyzeRouteDecision(t, req, decision)
			if got.ActionKind != "remediation" || got.Recommendations[0].Action != "Inspect the scheduler. [3]" {
				t.Errorf("reviewed unexpectedly: %+v", got.Recommendations[0])
			}
		})
	}
}
