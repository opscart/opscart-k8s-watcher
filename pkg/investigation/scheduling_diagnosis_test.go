package investigation

import (
	"strings"
	"testing"
)

// Simultaneous blockers are all reported, once each, with one check per kind.
func TestDiagnoseSchedulingBlockers(t *testing.T) {
	for _, f := range pods() {
		t.Run(f.name(), func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.unscheduled(), f.failedScheduling(30),
				f.blocker(BlockerCPU, "", 2), f.blocker(BlockerTaint, "node-role.kubernetes.io/control-plane", 1),
				f.blocker(BlockerCPU, "", 2), f.blocker(BlockerMemory, "", 2),
				f.spec("app", "api:1", ResourceDetail{CPURequest: "4", MemoryRequest: "8Gi"})))
			u := finding(t, r, FindingUnschedulable)
			want := "insufficient cpu on 2 nodes, untolerated taint node-role.kubernetes.io/control-plane on 1 node, insufficient memory on 2 nodes."
			if !strings.HasSuffix(u.Summary, want) || r.Outcome != OutcomeSupported || len(r.Findings) != 1 {
				t.Errorf("findings %v outcome %s summary %q", findingCodes(r), r.Outcome, u.Summary)
			}
			if got := actionCodes(r); len(got) != 3 || got[0] != ActionCompareRequests || got[1] != ActionCheckTolerations ||
				got[2] != ActionConfirmPodScheduled {
				t.Errorf("actions %v", got)
			}
			if a := recommendationFor(t, r, ActionCompareRequests); !strings.Contains(a.Summary, "app: cpu 4, memory 8Gi") ||
				!strings.Contains(a.Summary, "cpu and memory") {
				t.Errorf("requests check %q", a.Summary)
			}
			assertNoUnsupported(t, r, ActionInspectRunLogs)
		})
	}
}

// Claim existence follows DiagnoseVolume: absence only from a not-found
// lookup; an unavailable lookup is a limitation, never absence.
func TestDiagnoseSchedulingClaims(t *testing.T) {
	f := pods()[0]
	base := func(obs ...Observation) Case {
		return f.newCase(append([]Observation{f.unscheduled(), f.failedScheduling(30),
			f.blocker(BlockerUnboundClaim, "", 0)}, obs...)...)
	}
	t.Run("not found", func(t *testing.T) {
		r := mustMatch(t, DiagnoseKubernetes, base(f.claim(CodeClaimNotFound, "lab-data", "")))
		if got := findingCodes(r); len(got) != 1 || got[0] != FindingClaimNotFound || r.Outcome != OutcomeSupported {
			t.Errorf("findings %v outcome %s", got, r.Outcome)
		}
		for _, a := range r.Recommendations {
			if strings.Contains(a.Summary, "kubectl logs") || strings.Contains(strings.ToLower(a.Summary), "restart") {
				t.Errorf("unsupported %s: %s", a.Code, a.Summary)
			}
		}
	})
	for cause, g := range map[string]GapCode{"access_denied": GapAccessDenied, "timed_out": GapReadTimeout, "read_failed": GapReadFailed} {
		t.Run(cause, func(t *testing.T) {
			r := mustMatch(t, DiagnoseKubernetes, base(f.claim(CodeClaimLookupFailed, "lab-data", cause)))
			c := finding(t, r, FindingClaimUnknown)
			if !hasLimitCode(c, g) || strings.Contains(c.Summary, "not found") || r.Outcome != OutcomePartial {
				t.Errorf("finding %+v outcome %s", c, r.Outcome)
			}
		})
	}
	t.Run("unbound without lookup", func(t *testing.T) {
		r := mustMatch(t, DiagnoseScheduling, base())
		if u := finding(t, r, FindingUnschedulable); !strings.Contains(u.Summary, "unbound immediate PersistentVolumeClaims") {
			t.Errorf("summary %q", u.Summary)
		}
		recommendationFor(t, r, ActionCheckClaimBinding)
	})
	t.Run("scheduler reports claim not found", func(t *testing.T) {
		b := f.blocker(BlockerClaimNotFound, "", 0)
		b.Detail.Resource = Ref{Kind: "PersistentVolumeClaim", Name: "lab-data"}
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.unscheduled(), f.failedScheduling(30), b))
		if a := recommendationFor(t, r, ActionVerifyClaimExists); !strings.Contains(a.Summary, "lab-data") ||
			a.Command != (Command{Verb: VerbDescribe, Kind: "pvc", Name: "lab-data", Namespace: a.Target.Namespace}) {
			t.Errorf("check %q %+v", a.Summary, a.Command)
		}
	})
}

func TestDiagnoseSchedulingEvidenceLimits(t *testing.T) {
	f := pods()[1]
	t.Run("no event", func(t *testing.T) {
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.unscheduled()))
		if u := finding(t, r, FindingUnschedulable); !hasLimitCode(u, GapSchedulerReason) || r.Outcome != OutcomePartial {
			t.Errorf("finding %+v", u)
		}
		recommendationFor(t, r, ActionInspectSchedulerEvent)
	})
	t.Run("events timed out", func(t *testing.T) {
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.unscheduled(), f.eventsFailed("timed_out")))
		if u := finding(t, r, FindingUnschedulable); !hasLimitCode(u, GapReadTimeout) {
			t.Errorf("finding %+v", u)
		}
	})
	t.Run("unclassified or truncated message", func(t *testing.T) {
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.unscheduled(), f.failedScheduling(30), f.blocker(BlockerOther, "", 1)))
		if u := finding(t, r, FindingUnschedulable); !hasLimitCode(u, GapUnsupported) {
			t.Errorf("finding %+v", u)
		}
		recommendationFor(t, r, ActionInspectSchedulerEvent)
	})
	t.Run("mount failure on bound claim", func(t *testing.T) {
		bound := f.claim(CodeClaimFound, "data", "")
		bound.Detail.Reason = "Bound"
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.waiting("app", "ContainerCreating", 0), bound,
			f.volume("FailedMount", 40)))
		m := finding(t, r, FindingVolumeMount)
		if !strings.Contains(m.Summary, "Claim data is Bound") || !hasLimitCode(m, GapCauseUnverified) {
			t.Errorf("finding %+v", m)
		}
		recommendationFor(t, r, ActionInspectVolumeEvents)
		recommendationFor(t, r, ActionConfirmVolumeMounted)
	})
	t.Run("attach failure", func(t *testing.T) {
		r := mustMatch(t, DiagnoseScheduling, f.newCase(f.waiting("app", "ContainerCreating", 0), f.volume("FailedAttachVolume", 40)))
		finding(t, r, FindingVolumeAttach)
	})
}

func TestDiagnoseSchedulingNegative(t *testing.T) {
	f := pods()[0]
	for name, c := range map[string]Case{
		"scheduled and running":  f.newCase(f.running("app", true, 0, 0), f.failedScheduling(-300), f.blocker(BlockerCPU, "", 1)),
		"mount event of running": f.newCase(f.running("app", true, 0, 0), f.volume("FailedMount", -300)),
		"blocker without status": f.newCase(f.blocker(BlockerCPU, "", 1)),
	} {
		t.Run(name, func(t *testing.T) { mustNotMatch(t, DiagnoseScheduling, c) })
	}
}
