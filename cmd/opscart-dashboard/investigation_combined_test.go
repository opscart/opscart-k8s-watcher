package main

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// combine runs the unified local investigation of a scenario, with its log
// read when withLogs, and presents it as the dashboard does.
func combine(t *testing.T, s combinedScenario, withLogs bool) (combinedDiagnosis, *localDiagnosisView) {
	t.Helper()
	srv := &server{logsEnabled: true, podLogReader: localReader,
		kubectlContexts: map[string]string{s.subject.Cluster: s.subject.Cluster}}
	access, reads := investigation.LogsNotRequested, []localLogRead(nil)
	if withLogs && s.read != nil {
		access, reads = investigation.LogsRequested, []localLogRead{*s.read}
	}
	d, err := diagnoseCombined(context.Background(), s.subject, s.evidence(), access, reads, kubeNow)
	if err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	if !d.Local.Matched {
		t.Fatalf("%s: no diagnosis", s.name)
	}
	if err := d.Local.Result.Validate(); err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	return d, srv.localView(s.subject.Cluster, s.pod, fixtureIdentity(s.subject), s.evidence(), d, access)
}

// fixtureIdentity is the verified ownership a fixture's subject stands for.
func fixtureIdentity(subject investigation.Target) ownership.Identity {
	if subject.WorkloadKind == ownership.KindPod {
		return ownership.Identity{Namespace: subject.Namespace, Kind: ownership.KindPod, Name: subject.WorkloadName,
			UID: subject.WorkloadUID, Evidence: ownership.Standalone}
	}
	return ownership.Identity{Namespace: subject.Namespace, Kind: subject.WorkloadKind, Name: subject.WorkloadName,
		UID: subject.WorkloadUID, Evidence: ownership.Controlled}
}

// TestCombinedInvestigationWithoutAI produces readable reports of the seven
// acceptance workloads, Kubernetes-only and with their authorized log read,
// with no AI settings, provider or outbound policy involved.
func TestCombinedInvestigationWithoutAI(t *testing.T) {
	for _, s := range combinedScenarios() {
		t.Run(s.name, func(t *testing.T) {
			kube, kubeView := combine(t, s, false)
			t.Logf("== %s: kubernetes-only", s.name)
			reportCombined(t.Logf, kubeView)
			if kube.Local.Result.Findings[0].Code != s.primary {
				t.Fatalf("kubernetes-only primary %s, want %s", kube.Local.Result.Findings[0].Code, s.primary)
			}
			if kubeView.Logs.Analyzed || len(kubeView.App) > 0 {
				t.Fatal("the Kubernetes-only investigation analyzed a log")
			}
			if s.read == nil {
				checkScenario(t, s, kube.Local)
				if len(kubeView.Targets) != 0 {
					t.Fatalf("a run that never started is offered for log analysis: %+v", kubeView.Targets)
				}
				return
			}
			d, view := combine(t, s, true)
			t.Logf("== %s: with authorized log analysis", s.name)
			reportCombined(t.Logf, view)
			if !view.Logs.Analyzed || view.Logs.Container != s.read.container {
				t.Fatalf("log status %+v", view.Logs)
			}
			checkScenario(t, s, d.Local)
			if !slices.ContainsFunc(view.Targets, func(x diagLogTarget) bool {
				return x.Container == s.read.container && x.ContainerID == s.read.containerID
			}) {
				t.Fatalf("the analyzed run is not offered for analysis: %+v", view.Targets)
			}
		})
	}
}

func checkScenario(t *testing.T, s combinedScenario, l investigation.Local) {
	t.Helper()
	r := l.Result
	want, kube := s.primary, r.Findings[0].ID
	if s.analyzed != "" && slices.ContainsFunc(r.Findings, func(f investigation.Finding) bool { return f.Code == s.analyzed }) {
		want = s.analyzed
		// The Kubernetes-only primary stays, as supporting evidence.
		i := slices.IndexFunc(r.Findings, func(f investigation.Finding) bool { return f.Code == s.primary })
		if i < 1 {
			t.Fatalf("Kubernetes finding %s missing from %v", s.primary, findingCodesOf(r))
		}
		kube = r.Findings[i].ID
	}
	if r.Findings[0].Code != want {
		t.Fatalf("primary %s, want %s", r.Findings[0].Code, want)
	}
	if l.Decision.Finding != r.Findings[0].ID {
		t.Fatalf("decision %+v for primary %s", l.Decision, r.Findings[0].ID)
	}
	for _, code := range s.findings {
		if !slices.ContainsFunc(r.Findings, func(f investigation.Finding) bool { return f.Code == code }) {
			t.Errorf("finding %s missing from %v", code, findingCodesOf(r))
		}
	}
	for _, code := range s.next {
		if !slices.ContainsFunc(r.Recommendations, func(a investigation.Recommendation) bool {
			return a.Code == code && a.Kind == investigation.ActionNextCheck
		}) {
			t.Errorf("next check %s missing", code)
		}
	}
	for _, code := range s.forbidden {
		if slices.ContainsFunc(r.Recommendations, func(a investigation.Recommendation) bool { return a.Code == code }) {
			t.Errorf("unsupported recommendation %s", code)
		}
	}
	for _, code := range s.limits {
		if !slices.ContainsFunc(resultLimits(r), func(g diagLimit) bool { return g.Code == string(code) }) {
			t.Errorf("limitation %s missing", code)
		}
	}
	text := combinedText(r)
	for _, bad := range s.noText {
		if strings.Contains(text, bad) {
			t.Errorf("result states %q", bad)
		}
	}
	if slices.ContainsFunc(r.Recommendations, func(a investigation.Recommendation) bool {
		return a.Kind == investigation.ActionRemediation
	}) && s.relation != "" {
		t.Error("a remediation was proposed from an unverified relationship")
	}
	got := investigation.Relationship("")
	for _, rel := range l.Relations {
		if rel.Kubernetes == kube {
			got = rel.Kind
		}
	}
	if got != s.relation {
		t.Errorf("relationship to the primary finding %q, want %q (%+v)", got, s.relation, l.Relations)
	}
	checkCombinedInvariants(t, l)
}

// checkCombinedInvariants: unique IDs, references inside the result,
// relations naming kept findings, and no finding stronger than its support.
func checkCombinedInvariants(t *testing.T, l investigation.Local) {
	t.Helper()
	r := l.Result
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range r.Findings {
		ids[f.ID] = true
	}
	for _, rel := range l.Relations {
		if !ids[rel.Kubernetes] || !ids[rel.Application] || (rel.Statement != "" && !ids[rel.Statement]) {
			t.Fatalf("relation outside the result: %+v", rel)
		}
		if rel.Kind == investigation.RelationPossible && rel.Gap != investigation.GapCauseUnverified {
			t.Fatalf("a possible relationship without an unverified cause: %+v", rel)
		}
	}
	for _, f := range r.Findings {
		if f.Code == investigation.FindingSameRun && (f.Basis != investigation.BasisInferred ||
			!slices.ContainsFunc(f.Limits, func(g investigation.Gap) bool { return g.Code == investigation.GapCauseUnverified })) {
			t.Fatalf("same-run finding claims more than it shows: %+v", f)
		}
	}
}

func findingCodesOf(r investigation.Result) []investigation.FindingCode {
	var out []investigation.FindingCode
	for _, f := range r.Findings {
		out = append(out, f.Code)
	}
	return out
}

func combinedText(r investigation.Result) string {
	var parts []string
	for _, f := range r.Findings {
		parts = append(parts, f.Summary)
	}
	for _, a := range r.Recommendations {
		parts = append(parts, a.Summary)
	}
	return strings.Join(parts, "\n")
}

// The same evidence always yields the same result, and repeated
// diagnosis shares no storage with an earlier one.
func TestCombinedInvestigationDeterministic(t *testing.T) {
	for _, s := range combinedScenarios() {
		first, _ := combine(t, s, true)
		for i := 0; i < 5; i++ {
			again, _ := combine(t, s, true)
			if !reflect.DeepEqual(first.Local, again.Local) {
				t.Fatalf("%s: run %d differs", s.name, i)
			}
		}
	}
}

// How a run ended comes from the pod status and events that were read. A run
// the kubelet stopped for a failed probe did not end by itself.
func TestRunEnding(t *testing.T) {
	for name, tc := range map[string]struct {
		ended  *corev1.ContainerStateTerminated
		killed time.Duration // of a Killing event for a failed probe; 0 means none
		by     string
		want   logsignal.Ending
	}{
		"exited nonzero":            {endedRun("Error", 1, 5*time.Minute, 2*time.Minute, "p"), 0, "", logsignal.EndingFailed},
		"exited 255":                {endedRun("Error", 255, 5*time.Minute, 2*time.Minute, "p"), 0, "", logsignal.EndingFailed},
		"exited 0":                  {endedRun("Completed", 0, 5*time.Minute, 2*time.Minute, "p"), 0, "", logsignal.EndingClean},
		"SIGKILL":                   {endedRun("Error", 137, 5*time.Minute, 2*time.Minute, "p"), 0, "", logsignal.EndingStopped},
		"out of memory":             {endedRun("OOMKilled", 1, 5*time.Minute, 2*time.Minute, "p"), 0, "", logsignal.EndingStopped},
		"probe killed it":           {endedRun("Error", 2, 5*time.Minute, 2*time.Minute, "p"), 3 * time.Minute, "kubelet", logsignal.EndingStopped},
		"probe killed a later run":  {endedRun("Error", 2, 5*time.Minute, 2*time.Minute, "p"), time.Minute, "kubelet", logsignal.EndingFailed},
		"not reported by a kubelet": {endedRun("Error", 2, 5*time.Minute, 2*time.Minute, "p"), 3 * time.Minute, "someone", logsignal.EndingFailed},
		"another run":               {endedRun("Error", 1, 5*time.Minute, 2*time.Minute, "other"), 0, "", logsignal.EndingUnknown},
	} {
		pod := fixturePod("lab", "kiln", "u", nil, corev1.Container{Name: "app"})
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "CrashLoopBackOff", 3, tc.ended)}
		ev := kubernetesEvidence{pod: pod}
		if tc.killed != 0 {
			ev.events = []corev1.Event{podEventFor(pod, "e", "Normal", "Killing", tc.by, "spec.containers{app}",
				"Container app failed liveness probe, will be restarted", 1, tc.killed)}
		}
		if got := runEnding(ev, localLogRead{container: "app", containerID: "containerd://p"}); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	pod := fixturePod("lab", "kiln", "u", nil, corev1.Container{Name: "app"})
	for ready, want := range map[bool]logsignal.Ending{true: logsignal.EndingHealthy, false: logsignal.EndingUnready} {
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{kubeRunningStatus("app", ready, time.Minute, 0)}
		if got := runEnding(kubernetesEvidence{pod: pod}, localLogRead{container: "app", containerID: "containerd://app-now"}); got != want {
			t.Errorf("ready %v: %q, want %q", ready, got, want)
		}
	}
}
