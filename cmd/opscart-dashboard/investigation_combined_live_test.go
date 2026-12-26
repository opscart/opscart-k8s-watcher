package main

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
)

// TestLiveCombinedInvestigation runs the production local investigation of
// one pod on a local Minikube cluster twice: Kubernetes-only, as the
// Evidence page builds it from the pod and events it already read, then
// with one explicitly requested log analysis of one selected run, in at
// most maxLogRequests log requests, as the
// local analysis endpoint performs it. It is skipped unless
// OPSCART_RUN_LOCAL_INVESTIGATION=1 and needs the same explicit context,
// namespace and workload as TestLiveLocalInvestigation, with
// OPSCART_TEST_ALLOW_LOGS=true and OPSCART_LOGS_ENABLED not false.
//
// The pod is the workload's newest (OPSCART_TEST_POD selects another of
// its pods); replicas are never aggregated. The run is the blocking init
// container's, else the first application container's, previous run when
// its current run cannot be read; OPSCART_TEST_CONTAINER and
// OPSCART_TEST_RUN (current or previous) select explicitly. A workload with
// no readable run is reported Kubernetes-only.
//
// It is read-only behind the same guard as the other live harnesses, opens
// no database, calls no AI provider and prints codes, structured values and
// the engine's own summaries, never a log line or event message.
func TestLiveCombinedInvestigation(t *testing.T) {
	if os.Getenv("OPSCART_RUN_LOCAL_INVESTIGATION") != "1" {
		t.Skip("set OPSCART_RUN_LOCAL_INVESTIGATION=1 to run against a local Minikube cluster")
	}
	settings, err := parseLiveSettings(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	counter := &localProviderCounter{}
	srv := &server{logsEnabled: logPreviewEnabledFromEnv(), podLogReader: readPodLogs, aiProvider: counter,
		logTransmission: aianalysis.LogTransmissionOff, kubectlContexts: map[string]string{settings.context: settings.context}}
	if !srv.permitsLocalLogReads() {
		t.Fatal("OPSCART_LOGS_ENABLED disables local log reads")
	}
	if srv.permitsLogSignals() || srv.permitsLogExcerpts() {
		t.Fatal("outbound log sharing must be off for this harness")
	}
	guard := &readOnlyGuard{}
	client, host := liveClient(t, settings.context, guard)
	ctx, cancel := context.WithTimeout(context.Background(), liveTotalTimeout)
	defer cancel()
	verifyMinikube(t, ctx, client, host)
	subject, pods := resolveLiveTarget(t, ctx, client, settings)
	pod := pods[0]
	if name := os.Getenv("OPSCART_TEST_POD"); name != "" {
		i := slices.IndexFunc(pods, func(p *corev1.Pod) bool { return p.Name == name })
		if i < 0 {
			t.Fatalf("pod %s is not one of the workload's pods", name)
		}
		pod = pods[i]
	}
	identity := newOwnerResolver(client, nil).identify(pod)
	t.Logf("target: context=%s (local minikube verified) namespace=%s workload=%s/%s uid=%s pods=%d selected=%s uid=%s",
		settings.context, settings.namespace, subject.WorkloadKind, subject.WorkloadName, subject.WorkloadUID,
		len(pods), pod.Name, pod.UID)
	checkLiveIdentity(t, identity, subject)

	requests, logs := guard.count(), guard.logRequests()
	readCtx, cancelRead := context.WithTimeout(ctx, liveReadTimeout)
	events, eventsErr := listPodEvents(readCtx, client, pod.Namespace, pod.Name, string(pod.UID))
	cancelRead()
	page := srv.pageLocalDiagnosis(settings.context, pod, identity, events, eventsErr, time.Now().UTC())
	t.Logf("== kubernetes-only (Evidence page): kubernetes requests=%d application log requests=%d",
		guard.count()-requests, guard.logRequests()-logs)
	reportCombined(t.Logf, page)
	if guard.logRequests() != logs {
		t.Fatal("the Kubernetes-only investigation read a container log")
	}

	requests, logs = guard.count(), guard.logRequests()
	combined := page
	target, ok, err := liveLogTarget(pod, os.Getenv)
	switch {
	case err != nil:
		t.Fatal(err)
	case !ok:
		t.Logf("== authorized log analysis: not requested — no container run of pod %s can be read", pod.Name)
	default:
		label, _ := investigationIdentityLabels(identity, pod.Name)
		req := localLogRequest{cluster: settings.context, namespace: pod.Namespace, pod: pod.Name, podUID: string(pod.UID),
			workload: label, container: target.Container, containerID: target.ContainerID, previous: target.Run == "previous"}
		runCtx, cancelRun := context.WithTimeout(ctx, localAnalysisTimeout)
		inv, err := srv.investigateLocalLogs(runCtx, client, nil, req)
		cancelRun()
		t.Logf("== authorized log analysis: container=%s run=%s container_id=%s kubernetes requests=%d application log requests=%d",
			target.Container, target.Run, shortID(target.ContainerID), guard.count()-requests, guard.logRequests()-logs)
		if err != nil {
			status, _, message := localAnalysisFailure(err)
			t.Fatalf("local log analysis rejected: %d %s", status, message)
		}
		combined = srv.localView(settings.context, inv.ev.pod, inv.identity, inv.ev, inv.diagnosis, "requested")
		reportCombined(t.Logf, combined)
		if n := guard.logRequests() - logs; n > maxLogRequests || n != inv.logReads {
			t.Fatalf("one selected run took %d log requests, %d counted", n, inv.logReads)
		}
	}
	t.Logf("== difference: kubernetes-only findings=%d (%s); combined findings=%d (%s)",
		findingCount(page), findingList(page), findingCount(combined), findingList(combined))

	t.Logf("totals: kubernetes requests=%d (all GET; secret or configmap reads: 0); application log requests=%d; provider calls=%d",
		guard.count(), guard.logRequests(), counter.calls)
	if counter.calls != 0 {
		t.Fatalf("an AI provider was called %d times", counter.calls)
	}
	if v := guard.violations(); len(v) > 0 {
		t.Fatalf("non-read-only requests were refused: %s", strings.Join(v, ", "))
	}
	for _, v := range []*localDiagnosisView{page, combined} {
		if v.Matched {
			if err := v.Result.Validate(); err != nil {
				t.Fatalf("result validation: %v", err)
			}
		}
	}
}

// liveLogTarget selects the run to analyze: as OPSCART_TEST_CONTAINER and
// OPSCART_TEST_RUN say, else the blocking init container's or the first
// application container's readable run, current before previous.
func liveLogTarget(pod *corev1.Pod, getenv func(string) string) (diagLogTarget, bool, error) {
	container, run := getenv("OPSCART_TEST_CONTAINER"), getenv("OPSCART_TEST_RUN")
	if run != "" && run != "current" && run != "previous" {
		return diagLogTarget{}, false, errors.New("OPSCART_TEST_RUN must be current or previous")
	}
	if container == "" {
		if init, _ := blockingInitContainer(pod); init != nil {
			container = init.Name
		} else if len(pod.Spec.Containers) > 0 {
			container = pod.Spec.Containers[0].Name
		}
	}
	targets := localLogTargets(pod)
	for _, want := range []string{run, "current", "previous"} {
		for _, target := range targets {
			if target.Container == container && (want == "" || target.Run == want) && (run == "" || target.Run == run) {
				return target, true, nil
			}
		}
	}
	if getenv("OPSCART_TEST_CONTAINER") != "" || run != "" {
		return diagLogTarget{}, false, errors.New("the selected container run cannot be read")
	}
	return diagLogTarget{}, false, nil
}

func findingCount(v *localDiagnosisView) int {
	if v.Primary == nil {
		return 0
	}
	return 1 + len(v.Others)
}

func findingList(v *localDiagnosisView) string {
	if v.Primary == nil {
		return "none"
	}
	codes := []string{v.Primary.Code}
	for _, f := range v.Others {
		codes = append(codes, f.Code)
	}
	return strings.Join(codes, ",")
}

// reportCombined prints a local diagnosis view: identity, collection, log
// status, findings by priority, relationships, recommendations with their
// commands, limitations and evidence references. Only codes, structured
// values and the engine's summaries are printed.
func reportCombined(logf func(string, ...any), v *localDiagnosisView) {
	logf("  identity: cluster=%s namespace=%s workload=%s (%s/%s uid=%s) pod=%s uid=%s",
		v.Cluster, v.Namespace, v.Workload.Label, v.Workload.Kind, v.Workload.Name, v.Workload.UID, v.Pod.Name, v.Pod.UID)
	logf("  evidence collection: %s (events available=%v observations=%d omitted=%d)",
		v.Collect.Status, v.Collect.Events, v.Collect.Observations, v.Collect.Omitted)
	l := v.Logs
	switch {
	case l.Outcome == "":
		logf("  application logs: access=%s permitted=%v — not read", l.Access, l.Permitted)
	default:
		logf("  application logs: access=%s outcome=%s analyzed=%v container=%s run=%s container_id=%s lines=%d recognized=%d omitted=%d truncated=%v",
			l.Access, l.Outcome, l.Analyzed, l.Container, l.Run, shortID(l.ContainerID), l.Lines, l.Recognized, l.Omitted, l.Truncated)
	}
	if c := l.Coverage; c != nil {
		logf("  log coverage: requests=%d bytes=%d complete=%v gap=%s newest_unverified=%v retried=%v identity=%s — %s",
			c.Requests, c.Bytes, c.Complete, c.Gap, c.NewestUnverified, c.Retried, c.Identity, strings.Join(c.notes(), " "))
	}
	var targets []string
	for _, t := range v.Targets {
		targets = append(targets, t.Container+"/"+t.Run)
	}
	logf("  readable runs for log analysis: %s", listOrNone(targets, ", "))
	if !v.Available {
		logf("  diagnosis: unavailable (%s)", limitList(v.Limits))
		return
	}
	if !v.Matched {
		logf("  diagnosis: none — no local rule applies")
		return
	}
	validation := "ok"
	if err := v.Result.Validate(); err != nil {
		validation = "rejected: " + err.Error()
	}
	logf("  outcome=%s result_validation=%s", v.Outcome, validation)
	finding := func(label string, f diagFinding) {
		logf("  %s %s %s basis=%s strength=%s container=%s run=%s support=%s limits=%s", label, f.ID, f.Code,
			f.Basis, f.Strength, f.Container, f.Run, strings.Join(f.Support, ","), strings.Join(f.Limits, ","))
		logf("      %s", f.Summary)
	}
	finding("primary", *v.Primary)
	for i, f := range v.Others {
		label := "supporting"
		if i >= 2 {
			label = "additional"
		}
		finding(label, f)
	}
	for _, r := range v.Relations {
		logf("  relation %s~%s %s statement=%s gap=%s", r.Kubernetes, r.Application, r.Kind, r.Statement, r.Gap)
	}
	for _, group := range []struct {
		label   string
		actions []diagAction
	}{{"next check", v.Next}, {"remediation", v.Remedy}, {"verification", v.Verify}} {
		if len(group.actions) == 0 && group.label == "remediation" {
			logf("  remediation: none supported by the evidence")
		}
		for _, a := range group.actions {
			logf("  %s %s (for %s): %s", group.label, a.Code, strings.Join(a.Findings, ","), a.Summary)
			if a.Command != "" {
				logf("      command: %s", a.Command)
			}
		}
	}
	logf("  unresolved diagnostic limitations: %s", limitList(v.Limits))
	refs := func(items []diagEvidence) string {
		var out []string
		for _, e := range items {
			out = append(out, e.ID+"="+e.Code)
		}
		return listOrNone(out, ", ")
	}
	logf("  kubernetes evidence: %s", refs(v.Kube))
	logf("  application log evidence: %s", refs(v.App))
}

func limitList(limits []diagLimit) string {
	var codes []string
	for _, l := range limits {
		if !slices.Contains(codes, l.Code) {
			codes = append(codes, l.Code)
		}
	}
	return listOrNone(codes, ",")
}

func listOrNone(items []string, sep string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, sep)
}
