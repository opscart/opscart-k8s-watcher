package main

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	choiceAppLog   = "ERROR connection refused by upstream"
	choiceProxyLog = "ERROR listener closed by upstream"
)

// choiceStatus is one state of a crash-looping container.
func choiceStatus(name, state string) corev1.ContainerStatus {
	last := endedRun("Error", 2, 3*time.Minute, 2*time.Minute, name+"-prev")
	switch state {
	case "running":
		s := kubeRunningStatus(name, true, 20*time.Second, 5)
		s.LastTerminationState.Terminated = last
		return s
	case "terminated":
		return corev1.ContainerStatus{Name: name, RestartCount: 5, LastTerminationState: corev1.ContainerState{Terminated: last},
			State: corev1.ContainerState{Terminated: endedRun("Error", 2, time.Minute, time.Second, name+"-now")}}
	}
	return waitingStatus(name, "CrashLoopBackOff", 5, last)
}

// newChoiceHarness serves a crash-loop finding for a pod with the given
// containers in order. Each container's log says whose it is.
func newChoiceHarness(t *testing.T, names []string, statuses ...corev1.ContainerStatus) (*evidenceHarness, *clusterScan, *corev1.Pod) {
	t.Helper()
	scan, db, pod := aiLogSignalsCrashFixture("prod", 5, true, false, 0)
	pod.Spec.Containers = nil
	for _, name := range names {
		pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
	}
	pod.Status.ContainerStatuses = statuses
	publishChoicePod(scan, pod)
	h := newEvidenceHarnessFor(t, scan, db, pod, "")
	h.readLog = func(o *corev1.PodLogOptions) string {
		if o.Container == istioProxyContainerName {
			return stampedLog(choiceProxyLog)
		}
		return stampedLog(choiceAppLog)
	}
	return h, scan, pod
}

// publishChoicePod scans the pod: the real classification and its evidence.
func publishChoicePod(scan *clusterScan, pod *corev1.Pod) {
	scan.wasteAudit = analyzer.AnalyzeWaste(analyzer.WasteSnapshot{Pods: []corev1.Pod{*pod}}, 7, kubeNow)
	scan.aiPodEvidence = buildWarRoomAIPodEvidenceIndex([]*corev1.Pod{pod}, nil, true, true, scan.report.Timestamp)
}

// The proxy's log is refused as AI evidence even when the operator names the
// proxy, before anything is read, and stays readable in the local viewer.
func TestProxyLogIsNeverAIEvidence(t *testing.T) {
	proxy := choiceStatus(istioProxyContainerName, "running")
	h, _, _ := newChoiceHarness(t, []string{istioProxyContainerName, "app"}, choiceStatus("app", "waiting"), proxy)
	for _, run := range []string{"", "current", "previous"} {
		form := url.Values{"issue": {h.selector}, "container": {istioProxyContainerName}}
		if run != "" {
			form.Set("run", run)
		}
		rec := h.post("/api/warroom/ai-evidence-preview", form)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "container_excluded") {
			t.Errorf("run %q: %d %s", run, rec.Code, rec.Body.String())
		}
	}
	if h.reads != 0 || h.provider.callCount() != 0 {
		t.Fatalf("refused preview read %d logs and made %d provider calls", h.reads, h.provider.callCount())
	}
	local := h.get("/api/investigation/logs?cluster=prod&ns=payments&pod=payments-0&type=crash_loop&container=istio-proxy&previous=true")
	if local.Code != http.StatusOK || !strings.Contains(local.Body.String(), choiceProxyLog) {
		t.Errorf("local proxy log: %d %s", local.Code, local.Body.String())
	}
}

// A native sidecar that blocks startup is the automatic target. Its state is
// evidence; its log is not read.
func TestBlockingNativeSidecarLogIsNotRead(t *testing.T) {
	h, _, pod := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "PodInitializing", 0, nil)}
	always := corev1.ContainerRestartPolicyAlways
	pod.Spec.InitContainers = []corev1.Container{{Name: istioProxyContainerName, RestartPolicy: &always}}
	pod.Status.InitContainerStatuses = []corev1.ContainerStatus{choiceStatus(istioProxyContainerName, "waiting")}
	if _, err := h.client.CoreV1().Pods(pod.Namespace).Update(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	p := h.preview(t)
	if h.reads != 0 || p.Review.Excerpt || !strings.Contains(strings.Join(previewDetails(p.Items), "\n"), "container=istio-proxy; source_unavailable=container_excluded") {
		t.Errorf("reads=%d items=%v", h.reads, previewDetails(p.Items))
	}
}

// The last check before sending refuses a proxy excerpt however it was built,
// and a result cached from one is not shown.
func TestOutboundCheckRefusesProxyExcerpt(t *testing.T) {
	h, _, _ := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
	for container, want := range map[string]bool{"app": true, istioProxyContainerName: false} {
		items := []aianalysis.EvidenceItem{{Type: aianalysis.EvidenceLogExcerpt, ContainerOutput: true,
			Summary: "Selected sanitized container log excerpt", Details: "container=" + container + "; run=previous; observed_restart_count=5\nERROR failed"}}
		if got := h.srv.permitsAIRequest(aianalysis.AnalysisRequest{IncidentInvestigation: true, Evidence: items}); got != want {
			t.Errorf("%s: permitted=%v", container, got)
		}
		entry := warRoomAICacheEntry{RuntimeKey: h.srv.aiRuntime.key(), Policy: h.srv.disclosurePolicy(), IncidentEvidence: true, Evidence: items}
		if got := h.srv.permitsCachedAI(entry); got != want {
			t.Errorf("%s: cached result shown=%v", container, got)
		}
	}
}

// A pending approval that holds a proxy excerpt is not sent, whatever built it.
func TestPendingApprovalOfAProxyExcerptIsNotSent(t *testing.T) {
	h, _, _ := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
	snapshot, ok := h.srv.evidenceSnapshots().get(h.preview(t).SnapshotID, "prod", h.selector)
	if !ok || !h.srv.currentSubmission(snapshot.submission) {
		t.Fatal("the untouched preview is not a current submission")
	}
	s := snapshot.submission
	s.request.Evidence = cloneEvidenceItems(s.request.Evidence)
	for i := range s.request.Evidence {
		if item := &s.request.Evidence[i]; item.Type == aianalysis.EvidenceLogExcerpt {
			item.Details = strings.Replace(item.Details, "container=app;", "container=istio-proxy;", 1)
		}
	}
	var err error
	if s.disclosure, err = aianalysis.PreviewRequest(h.srv.aiProvider, s.request); err != nil || !strings.Contains(s.disclosure.Body, "container=istio-proxy;") {
		t.Fatalf("fixture holds no proxy excerpt: %v", err)
	}
	if _, err := h.srv.analyzeWithPolicy(t.Context(), s, &s.disclosure); err == nil || h.provider.callCount() != 0 {
		t.Errorf("sent: err=%v calls=%d", err, h.provider.callCount())
	}
}

// Without a choice the server names the container from evidence or none at
// all; the order of the pod's containers decides nothing.
func TestUnchosenContainerIsNeverGuessed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		names    []string
		statuses []corev1.ContainerStatus
		want     string // container whose log is read, "" for none
	}{
		{"single", []string{"app"}, []corev1.ContainerStatus{choiceStatus("app", "running")}, "app"},
		{"proxy first, app waiting", []string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{healthy(istioProxyContainerName), choiceStatus("app", "waiting")}, "app"},
		{"app first, app waiting", []string{"app", istioProxyContainerName}, []corev1.ContainerStatus{choiceStatus("app", "waiting"), healthy(istioProxyContainerName)}, "app"},
		{"proxy first, app running between failures", []string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{healthy(istioProxyContainerName), choiceStatus("app", "running")}, "app"},
		{"app first, app terminated", []string{"app", istioProxyContainerName}, []corev1.ContainerStatus{choiceStatus("app", "terminated"), healthy(istioProxyContainerName)}, "app"},
		{"two failing in different states", []string{"app", "worker"}, []corev1.ContainerStatus{choiceStatus("app", "running"), choiceStatus("worker", "waiting")}, ""},
		{"app and proxy failing", []string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{choiceStatus(istioProxyContainerName, "running"), choiceStatus("app", "waiting")}, ""},
		{"two failing", []string{"app", "worker"}, []corev1.ContainerStatus{choiceStatus("app", "waiting"), choiceStatus("worker", "waiting")}, ""},
		{"two failing, reversed", []string{"worker", "app"}, []corev1.ContainerStatus{choiceStatus("worker", "waiting"), choiceStatus("app", "waiting")}, ""},
		{"proxy failing", []string{istioProxyContainerName, "app"}, []corev1.ContainerStatus{choiceStatus(istioProxyContainerName, "waiting"), healthy("app")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := newChoiceHarness(t, tc.names, tc.statuses...)
			p := h.preview(t)
			if tc.want == "" {
				if h.reads != 0 || p.Review.Excerpt || !p.Review.ChooseContainer {
					t.Fatalf("reads=%d review=%+v", h.reads, p.Review)
				}
				return
			}
			if h.reads != 1 || h.options[0].Container != tc.want || p.Review.Container != tc.want || p.Review.ChooseContainer {
				t.Fatalf("reads=%+v review=%+v", h.options, p.Review)
			}
		})
	}
}

// An explicit choice settles an ambiguous pod for the run it names, and the
// approved request carries that container's log only.
func TestExplicitContainerChoice(t *testing.T) {
	for _, run := range []string{"current", "previous"} {
		h, _, _ := newChoiceHarness(t, []string{"app", "worker"}, choiceStatus("app", "running"), choiceStatus("worker", "running"))
		p := h.previewFor(t, url.Values{"issue": {h.selector}, "container": {"worker"}, "run": {run}})
		if h.reads != 1 || h.options[0].Container != "worker" || h.options[0].Previous != (run == "previous") || p.Review.Container != "worker" || p.Review.Run != run {
			t.Fatalf("%s: reads=%+v review=%+v", run, h.options, p.Review)
		}
		if rec := h.investigate(p.SnapshotID); rec.Code != http.StatusOK || h.provider.callCount() != 1 {
			t.Fatalf("%s: investigate %d", run, rec.Code)
		}
	}
}

// An approved preview does not outlive the pod or container state it shows.
func TestApprovalEndsWithTheObservedState(t *testing.T) {
	for _, change := range []string{"terminated", "running", "replaced"} {
		h, scan, pod := newChoiceHarness(t, []string{"app"}, choiceStatus("app", "waiting"))
		p := h.preview(t)
		next := pod.DeepCopy()
		if change == "replaced" {
			next.UID = "replacement"
		} else {
			next.Status.ContainerStatuses[0] = choiceStatus("app", change)
		}
		publishChoicePod(scan, next)
		if rec := h.investigate(p.SnapshotID); rec.Code != http.StatusConflict || h.provider.callCount() != 0 {
			t.Errorf("%s: %d with %d provider calls", change, rec.Code, h.provider.callCount())
		}
	}
}

var (
	viewerPattern = regexp.MustCompile(`(?s)<select[^>]*id="inv-log-container".*?</select>`)
	chosenPattern = regexp.MustCompile(`<option value="([^"]+)"[^>]* selected`)
)

// shownContainer is the container the Evidence page opens with.
func shownContainer(t *testing.T, h *evidenceHarness, pod *corev1.Pod, container, issueType string) (string, string) {
	t.Helper()
	name := pod.Name
	if container != "" {
		name += "/" + container
	}
	rec := h.get("/investigate?" + url.Values{"cluster": {"prod"}, "ns": {pod.Namespace}, "pod": {name}, "type": {issueType}}.Encode())
	shown := chosenPattern.FindStringSubmatch(viewerPattern.FindString(rec.Body.String()))
	if rec.Code != http.StatusOK || shown == nil {
		t.Fatalf("status %d, no container shown", rec.Code)
	}
	return shown[1], rec.Body.String()
}

// The Evidence page opens with the container AI evidence is about, whichever
// state the scan saw and the pod is in by now.
func TestPageAndPreviewAgreeOnTheContainer(t *testing.T) {
	const proxy = istioProxyContainerName
	states := []string{"waiting", "terminated", "running"}
	for _, names := range [][]string{{proxy, "app"}, {"app", proxy}, {proxy, "worker", "app"}, {"app"}} {
		for _, scanned := range states {
			for _, live := range states {
				t.Run(strings.Join(names, " ")+" "+scanned+" then "+live, func(t *testing.T) {
					statuses := func(state string) (out []corev1.ContainerStatus) {
						for _, name := range names {
							if name == "app" {
								out = append(out, choiceStatus(name, state))
							} else {
								out = append(out, healthy(name))
							}
						}
						return out
					}
					h, _, pod := newChoiceHarness(t, names, statuses(scanned)...)
					now := pod.DeepCopy()
					now.Status.ContainerStatuses = statuses(live)
					if _, err := h.client.CoreV1().Pods(pod.Namespace).Update(context.Background(), now, metav1.UpdateOptions{}); err != nil {
						t.Fatal(err)
					}
					page, _ := shownContainer(t, h, pod, "", store.IssueCrashLoop)
					if p := h.preview(t); page != "app" || p.Review.Container != page || h.options[0].Container != page {
						t.Fatalf("page %s, preview %s, read %+v", page, p.Review.Container, h.options)
					}
				})
			}
		}
	}
}

// Where the scan does not decide, AI evidence selects no container and the
// page names every one that qualifies. A link that names one is kept, and a
// proxy stays readable on the page.
func TestPageKeepsAmbiguityAndNamedContainers(t *testing.T) {
	const proxy = istioProxyContainerName
	h, _, pod := newChoiceHarness(t, []string{proxy, "app", "worker"}, healthy(proxy), choiceStatus("app", "running"), choiceStatus("worker", "waiting"))
	page, body := shownContainer(t, h, pod, "", store.IssueCrashLoop)
	if note := "attributes this finding to several containers: also to container app. This page shows worker"; page != "worker" || !strings.Contains(body, note) {
		t.Errorf("page %s without the note %q", page, note)
	}
	if p := h.preview(t); h.reads != 0 || !p.Review.ChooseContainer {
		t.Errorf("%d reads, review %+v", h.reads, p.Review)
	}
	for _, name := range []string{proxy, "app"} {
		if page, _ := shownContainer(t, h, pod, name, store.IssueCrashLoop); page != name {
			t.Errorf("the link names %s, the page shows %s", name, page)
		}
	}
	h, _, pod = newChoiceHarness(t, []string{"app", proxy}, healthy("app"), choiceStatus(proxy, "running"))
	if page, _ := shownContainer(t, h, pod, "", store.IssueCrashLoop); page != proxy {
		t.Errorf("the proxy fails, the page shows %s", page)
	}
	if p := h.preview(t); h.reads != 0 || p.Review.Excerpt {
		t.Errorf("a proxy log was read for AI: %+v", p.Review)
	}
}
