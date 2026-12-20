package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// TestLiveKubernetesDiagnosis runs the production Kubernetes diagnosis
// (diagnoseKubernetesPod and investigation.DiagnoseKubernetes) against one
// workload on a local Minikube cluster. It is skipped unless
// OPSCART_RUN_LOCAL_INVESTIGATION=1 and needs the same explicit context,
// namespace and workload as TestLiveLocalInvestigation, never falling back to
// the kubeconfig's current context. It needs no log access and works with
// OPSCART_LOGS_ENABLED=false.
//
// It is read-only: the guard refuses any request that is not a GET, any
// Secret or ConfigMap request and any container log request. Per pod it
// reads the pod's own events by UID (at most 100), the dashboard's existing
// claim lookups for a pending pod, and the pod's node only when a
// termination or eviction makes node pressure relevant. It opens no
// database, calls no AI provider and prints fixed codes, structured values
// and the rules' own summaries, never an event message.
// OPSCART_TEST_EXPECT_FAMILY (termination, probe, memory, image,
// scheduling, configuration or none) optionally asserts the family of the
// first finding.
func TestLiveKubernetesDiagnosis(t *testing.T) {
	if os.Getenv("OPSCART_RUN_LOCAL_INVESTIGATION") != "1" {
		t.Skip("set OPSCART_RUN_LOCAL_INVESTIGATION=1 to run against a local Minikube cluster")
	}
	settings, err := parseLiveTarget(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	expect := os.Getenv("OPSCART_TEST_EXPECT_FAMILY")
	if err := validFamilyExpectation(expect); err != nil {
		t.Fatal(err)
	}
	counter := &localProviderCounter{}
	srv := &server{logsEnabled: logPreviewEnabledFromEnv(), aiProvider: counter, podLogReader: localReader,
		logTransmission: aianalysis.LogTransmissionOff}
	if srv.permitsLogSignals() || srv.permitsLogExcerpts() {
		t.Fatal("outbound log sharing must be off for this harness")
	}

	guard := &readOnlyGuard{noLogs: true}
	client, host := liveClient(t, settings.context, guard)
	ctx, cancel := context.WithTimeout(context.Background(), liveTotalTimeout)
	defer cancel()
	verifyMinikube(t, ctx, client, host)
	subject, pods := resolveLiveTarget(t, ctx, client, settings)
	t.Logf("workload: context=%s (local minikube verified) namespace=%s %s/%s uid=%s pods=%d examined=%d",
		settings.context, settings.namespace, subject.WorkloadKind, subject.WorkloadName, subject.WorkloadUID,
		len(pods), min(len(pods), liveMaxPods))

	identities := newOwnerResolver(client, nil)
	var families []string
	for i, pod := range pods[:min(len(pods), liveMaxPods)] {
		t.Logf("pod %d: %s uid=%s phase=%s", i+1, pod.Name, pod.UID, pod.Status.Phase)
		checkLiveIdentity(t, identities.identify(pod), subject)
		ev, collection := liveKubernetesEvidence(ctx, client, pod)
		d, err := diagnoseKubernetesPod(subject, ev, time.Now().UTC())
		if err != nil {
			t.Fatalf("Kubernetes diagnosis rejected the evidence: %v", err)
		}
		t.Logf("  evidence collection: %s; observations=%d omitted=%d", collection, len(d.Case.Evidence), d.Omitted)
		// The harness's context was selected explicitly and verified as local
		// Minikube, so it is authoritative for this run's commands.
		reportKubernetesDiagnosis(t.Logf, pod, d, func(c investigation.Command) (kubectlCommand, bool) {
			return renderCommand(c, subject.Cluster, settings.context, true)
		})
		families = append(families, firstFamily(d))
	}

	t.Logf("kubernetes requests: %d (all GET; secret or configmap reads: 0); application log requests: %d; provider calls: %d",
		guard.count(), guard.logRequests(), counter.calls)
	if counter.calls != 0 || guard.logRequests() != 0 {
		t.Fatalf("provider calls %d, log requests %d; want none", counter.calls, guard.logRequests())
	}
	if v := guard.violations(); len(v) > 0 {
		t.Fatalf("non-read-only requests were refused: %s", strings.Join(v, ", "))
	}
	if expect != "" && !slices.Contains(families, expect) {
		t.Fatalf("expected family %s, got %v", expect, families)
	}
}

func validFamilyExpectation(expect string) error {
	switch investigation.Family(expect) {
	case "", "none", investigation.FamilyTermination, investigation.FamilyProbe, investigation.FamilyMemory,
		investigation.FamilyImage, investigation.FamilyScheduling, investigation.FamilyConfiguration:
		return nil
	}
	return errors.New("OPSCART_TEST_EXPECT_FAMILY must be termination, probe, memory, image, scheduling, configuration or none")
}

// firstFamily is the family of the highest-priority finding, or "none".
func firstFamily(d kubernetesDiagnosis) string {
	if !d.Matched || len(d.Result.Findings) == 0 {
		return "none"
	}
	f, _ := investigation.FindingFamily(d.Result.Findings[0].Code)
	return string(f)
}

// liveKubernetesEvidence reads the pod's events, the dashboard's claim
// lookups and, when relevant, its node, each bounded and read-only.
func liveKubernetesEvidence(ctx context.Context, client kubernetes.Interface, pod *corev1.Pod) (kubernetesEvidence, string) {
	ev := kubernetesEvidence{pod: pod}
	var notes []string
	readCtx, cancel := context.WithTimeout(ctx, liveReadTimeout)
	sel := fields.Set{"involvedObject.uid": string(pod.UID)}.AsSelector().String()
	list, err := client.CoreV1().Events(pod.Namespace).List(readCtx, metav1.ListOptions{FieldSelector: sel, Limit: 100})
	cancel()
	if err != nil {
		ev.eventsErr = err
		notes = append(notes, "events unavailable ("+unavailableReason(err)+")")
	} else {
		ev.events = list.Items
		notes = append(notes, fmt.Sprintf("events=%d", len(list.Items)))
	}
	readCtx, cancel = context.WithTimeout(ctx, liveReadTimeout)
	ev.claims = investigationVolumeEvidence(readCtx, client, pod)
	cancel()
	notes = append(notes, fmt.Sprintf("claim lookups=%d", len(ev.claims)))
	if pod.Spec.NodeName != "" && nodeRelevant(pod) {
		readCtx, cancel = context.WithTimeout(ctx, liveReadTimeout)
		node, err := client.CoreV1().Nodes().Get(readCtx, pod.Spec.NodeName, metav1.GetOptions{})
		cancel()
		if err == nil {
			ev.node = node
			notes = append(notes, "node conditions read")
		} else {
			notes = append(notes, "node unavailable ("+unavailableReason(err)+")")
		}
	}
	ev.collectedAt = time.Now().UTC()
	state := "complete"
	if ev.eventsErr != nil {
		state = "partial"
	}
	return ev, state + " (" + strings.Join(notes, ", ") + ")"
}

// nodeRelevant reports evidence that node pressure could support: an
// eviction, an OOMKilled run or exit code 137.
func nodeRelevant(pod *corev1.Pod) bool {
	if pod.Status.Reason == "Evicted" {
		return true
	}
	for _, s := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		for _, t := range []*corev1.ContainerStateTerminated{s.State.Terminated, s.LastTerminationState.Terminated} {
			if t != nil && (t.Reason == "OOMKilled" || t.ExitCode == 137) {
				return true
			}
		}
	}
	return false
}

// reportKubernetesDiagnosis prints the containers, the diagnosis and its
// limitations: fixed codes, structured values, the rules' summaries and each
// proposed command as render quotes it.
func reportKubernetesDiagnosis(logf func(string, ...any), pod *corev1.Pod, d kubernetesDiagnosis,
	render func(investigation.Command) (kubectlCommand, bool)) {
	for _, s := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		state := "unreported"
		switch {
		case s.State.Waiting != nil:
			state = "waiting:" + warRoomAIReason(s.State.Waiting.Reason)
		case s.State.Running != nil:
			state = fmt.Sprintf("running ready=%v", s.Ready)
		case s.State.Terminated != nil:
			state = fmt.Sprintf("terminated:%s exit=%d", warRoomAIReason(s.State.Terminated.Reason), s.State.Terminated.ExitCode)
		}
		last := "none"
		if t := s.LastTerminationState.Terminated; t != nil {
			last = fmt.Sprintf("%s exit=%d", warRoomAIReason(t.Reason), t.ExitCode)
		}
		logf("  container %s id=%s state=%s restarts=%d last_termination=%s", s.Name, shortID(s.ContainerID), state, s.RestartCount, last)
	}
	if !d.Matched {
		logf("  diagnosis: none — no Kubernetes failure mechanism applies to the %d observations", len(d.Case.Evidence))
		return
	}
	r := d.Result
	validation := "ok"
	if err := r.Validate(); err != nil {
		validation = "rejected: " + err.Error()
	}
	var mechanisms []string
	for _, f := range r.Findings {
		if family, ok := investigation.FindingFamily(f.Code); ok && !slices.Contains(mechanisms, string(family)) {
			mechanisms = append(mechanisms, string(family))
		}
	}
	logf("  observed failure mechanism: %s", strings.Join(mechanisms, ", "))
	logf("  diagnosis: outcome=%s result_validation=%s", r.Outcome, validation)
	var limits []investigation.Gap
	for _, f := range r.Findings {
		logf("    finding %s %s basis=%s strength=%s support=%s", f.ID, f.Code, f.Basis, f.Strength, strings.Join(f.Support, ","))
		logf("      %s", f.Summary)
		limits = append(limits, f.Limits...)
	}
	for _, kind := range []investigation.ActionKind{investigation.ActionNextCheck, investigation.ActionRemediation,
		investigation.ActionVerification} {
		for _, a := range r.Recommendations {
			if a.Kind == kind {
				logf("    %s %s (for %s): %s", a.Kind, a.Code, strings.Join(a.Findings, ","), a.Summary)
				if cmd, ok := render(a.Command); ok {
					logf("      command: %s", cmd.Text)
					if cmd.Note != "" {
						logf("      note: %s", cmd.Note)
					}
				}
				limits = append(limits, a.Limits...)
			}
		}
	}
	if !slices.ContainsFunc(r.Recommendations, func(a investigation.Recommendation) bool {
		return a.Kind == investigation.ActionRemediation
	}) {
		logf("    remediation: none supported by the evidence")
	}
	logf("    unresolved diagnostic limitations: %s", gapList(append(limits, r.Gaps...)))
}
