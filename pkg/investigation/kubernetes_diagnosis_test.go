package investigation

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

var kubernetesRules = map[string]diagnose{"all": DiagnoseKubernetes, "termination": DiagnoseTermination,
	"probe": DiagnoseProbe, "memory": DiagnoseMemory, "image": DiagnoseImagePull,
	"scheduling": DiagnoseScheduling, "configuration": DiagnoseConfiguration}

// Evidence must belong to the case's cluster, namespace and workload; a
// mismatch is rejected, never diagnosed.
func TestDiagnoseKubernetesIdentity(t *testing.T) {
	f := pods()[0]
	crash := func(edit func(*Observation)) Case {
		end := f.ended("app", RecencyPrevious, "Error", 1, -100, -90)
		edit(&end)
		return f.newCase(end, f.waiting("app", "CrashLoopBackOff", 3))
	}
	for name, tc := range map[string]struct {
		edit func(*Observation)
		want error
	}{
		"foreign cluster":    {func(o *Observation) { o.Target.Cluster = "prod-eu-2" }, ErrForeignCluster},
		"other namespace":    {func(o *Observation) { o.Target.Namespace = "billing" }, ErrInvalidInput},
		"other workload":     {func(o *Observation) { o.Target.WorkloadName = "ledger" }, ErrInvalidInput},
		"other kind":         {func(o *Observation) { o.Target.WorkloadKind = "Pod" }, ErrInvalidInput},
		"malformed reason":   {func(o *Observation) { o.Detail.Reason = "Error: exit status 1" }, ErrInvalidInput},
		"negative count":     {func(o *Observation) { o.Detail.Count = -1 }, ErrInvalidInput},
		"run after assessed": {func(o *Observation) { o.Target.Run.StartedAt = at(600) }, ErrInvalidInput},
	} {
		for rule, diagnose := range kubernetesRules {
			t.Run(name+"/"+rule, func(t *testing.T) {
				if _, ok, err := diagnose(crash(tc.edit)); ok || !errors.Is(err, tc.want) {
					t.Errorf("matched=%v err=%v, want %v", ok, err, tc.want)
				}
			})
		}
	}
	t.Run("same workload name in two clusters", func(t *testing.T) {
		a, b := subjects[0], subjects[0]
		b.cluster = "cluster-b"
		var results []Result
		for _, s := range []subjectFixture{a, b} {
			p := podFixture{s: s, uid: "uid-same"}
			results = append(results, mustMatch(t, DiagnoseKubernetes, p.newCase(
				p.ended("app", RecencyPrevious, "Error", 1, -100, -90), p.waiting("app", "CrashLoopBackOff", 3))))
		}
		for i, r := range results {
			for _, o := range r.Evidence {
				if o.Target.Cluster != []string{"cluster-a", "cluster-b"}[i] {
					t.Errorf("result %d cites %s evidence", i, o.Target.Cluster)
				}
			}
			// The same command shape names the same pod in either cluster:
			// only the recommendation's Target.Cluster tells the consumer
			// which context to use, so the engine never renders one.
			for _, a := range r.Recommendations {
				if a.Command != (Command{}) && a.Target.Cluster != []string{"cluster-a", "cluster-b"}[i] {
					t.Errorf("result %d command for cluster %s", i, a.Target.Cluster)
				}
			}
		}
		logs := func(r Result) Command { return recommendationFor(t, r, ActionInspectRunLogs).Command }
		if logs(results[0]) != logs(results[1]) || logs(results[0]).Name != a.podName {
			t.Errorf("commands %+v %+v", logs(results[0]), logs(results[1]))
		}
	})
}

// A recreated pod's evidence never explains the current pod: it is excluded
// and disclosed as a replaced pod.
func TestDiagnoseKubernetesReplacedPod(t *testing.T) {
	f := pods()[0]
	old := podFixture{s: f.s, uid: "uid-old"}
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.running("app", false, -30, 0),
		old.probeFailed("app", ProbeLiveness, 500, 10, 20), old.kill("app", ProbeLiveness, 21),
		f.probeFailed("app", ProbeReadiness, 503, 3, 40)))
	if got := findingCodes(r); len(got) != 1 || got[0] != FindingReadinessFailing {
		t.Errorf("findings %v", got)
	}
	if !hasLimit(r.Gaps, GapReplacedPod) || r.Gaps[0].Support[0] != "o2" || len(r.Gaps[0].Support) != 2 {
		t.Errorf("gaps %+v", r.Gaps)
	}
	for _, o := range r.Evidence {
		if o.Target.PodUID == "uid-old" && !slices.Contains(r.Gaps[0].Support, o.ID) {
			t.Errorf("old pod evidence %s cited outside the gap", o.ID)
		}
	}
}

// Findings are ranked mechanism, supporting, historical; independent
// failures of separate containers are all kept; results are deterministic.
func TestDiagnoseKubernetesPriority(t *testing.T) {
	f := pods()[1]
	c := f.newCase(
		f.probeFailed("app", ProbeLiveness, 500, 4, -400), // before the latest run
		f.httpProbe("app", ProbeLiveness, "/live", "8080", 3),
		f.ended("app", RecencyPrevious, "Error", 1, -100, -90),
		f.waiting("app", "CrashLoopBackOff", 4712),
		f.running("proxy", false, -300, 0),
		f.probeFailed("proxy", ProbeReadiness, 503, 9, 40))
	first := mustMatch(t, DiagnoseKubernetes, c)
	want := []FindingCode{FindingExitNonZero, FindingReadinessFailing, FindingRestartBackoff, FindingProbeEarlier}
	if got := findingCodes(first); !reflect.DeepEqual(got, want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
	for i, f := range first.Findings {
		if f.ID != "F"+itoa(i+1) {
			t.Errorf("finding %d has ID %s", i, f.ID)
		}
	}
	kinds := []ActionKind{}
	for _, a := range first.Recommendations {
		kinds = append(kinds, a.Kind)
	}
	if !slices.IsSortedFunc(kinds, func(a, b ActionKind) int { return kindRank(a) - kindRank(b) }) {
		t.Errorf("recommendation kinds out of order: %v", kinds)
	}
	for _, a := range first.Recommendations {
		if a.Kind == ActionVerification && slices.Contains(a.Findings, "F4") {
			t.Errorf("verification relies on the historical finding: %+v", a)
		}
	}
	for range 20 {
		if again := mustMatch(t, DiagnoseKubernetes, c); !reflect.DeepEqual(again, first) {
			t.Fatal("result differs between runs")
		}
	}
}

// Bounds keep the most important findings and disclose the omission.
func TestDiagnoseKubernetesBounds(t *testing.T) {
	f := pods()[0]
	var obs []Observation
	for i := range 20 {
		name := "c" + itoa(i)
		obs = append(obs, f.ended(name, RecencyPrevious, "Error", 1, -100, -90), f.waiting(name, "CrashLoopBackOff", 2))
	}
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(obs...))
	if len(r.Findings) != maxFindings || len(r.Recommendations) > maxActions || !hasLimit(r.Gaps, GapBounded) {
		t.Errorf("findings %d actions %d gaps %v", len(r.Findings), len(r.Recommendations), r.Gaps)
	}
	for _, fd := range r.Findings {
		if fd.Code == FindingRestartBackoff {
			t.Error("a supporting finding displaced a mechanism")
		}
	}
}

// The result carries only cited evidence and every citation resolves;
// healthy evidence and an empty case match nothing.
func TestDiagnoseKubernetesEvidence(t *testing.T) {
	f := pods()[0]
	r := mustMatch(t, DiagnoseKubernetes, f.newCase(f.spec("app", "api:1", ResourceDetail{}), f.running("sidecar", true, 0, 0),
		f.ended("app", RecencyPrevious, "Error", 2, -100, -90), f.waiting("app", "CrashLoopBackOff", 3)))
	cited := map[string]bool{}
	for _, fd := range r.Findings {
		for _, id := range fd.Support {
			cited[id] = true
		}
	}
	for _, a := range r.Recommendations {
		for _, id := range a.Support {
			cited[id] = true
		}
	}
	for _, o := range r.Evidence {
		if !cited[o.ID] {
			t.Errorf("uncited evidence %s in the result", o.ID)
		}
		if o.Target.Container == "sidecar" {
			t.Error("the healthy sidecar was cited")
		}
	}
	mustNotMatch(t, DiagnoseKubernetes, f.newCase(f.running("app", true, 0, 0), f.spec("app", "api:1", ResourceDetail{})))
	mustNotMatch(t, DiagnoseKubernetes, f.newCase())
}

// Every finding code a family emits names its family.
func TestFindingFamily(t *testing.T) {
	for _, code := range []FindingCode{FindingExitNonZero, FindingExitsSuccessfully, FindingSignalTermination,
		FindingStartFailed, FindingTerminatedUnknown, FindingRestartBackoff, FindingLivenessFailing,
		FindingReadinessFailing, FindingStartupFailing, FindingProbeEarlier, FindingProbeRestart, FindingOOMKilled,
		FindingSigkill, FindingNodeMemoryPressure, FindingEvicted, FindingImagePull, FindingImageInvalid,
		FindingUnschedulable, FindingVolumeMount, FindingVolumeAttach, FindingClaimNotFound, FindingClaimUnknown,
		FindingConfigMissing, FindingConfigError, FindingCreateError, FindingWaitingOnInit} {
		if _, ok := FindingFamily(code); !ok {
			t.Errorf("%s has no family", code)
		}
	}
	if _, ok := FindingFamily(FindingTokenRejected); ok {
		t.Error("a log finding was given a Kubernetes family")
	}
}
