package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/opscart/opscart-k8s-watcher/pkg/aianalysis"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
	"github.com/opscart/opscart-k8s-watcher/pkg/ownership"
)

// TestLiveLocalInvestigation runs the production local log pipeline against
// one workload on a local Minikube cluster. It is skipped unless
// OPSCART_RUN_LOCAL_INVESTIGATION=1, and it needs an explicit context,
// namespace, workload and OPSCART_TEST_ALLOW_LOGS=true; it never falls back
// to the kubeconfig's current context. OPSCART_TEST_WORKLOAD_KIND is
// Deployment (the default) or Pod. A Pod must be standalone: it is resolved
// by its exact name and UID, and ownership is never inferred from a name.
//
// It is read-only: every API request is checked to be a GET outside Secrets
// and ConfigMaps. It reads at most liveMaxPods pods, liveMaxContainers
// containers per pod and the distinct runs Kubernetes reports for each
// container, each through the dashboard's bounded log reader (200 lines,
// 256 KiB). A read is attributed to a run only by the container ID the pod
// status reports, confirmed unchanged after the read; content and sizes are
// never compared. It calls no AI provider, opens no database and keeps no log
// bytes after the report, which prints counts, fixed categories and the
// rules' own findings, never a log line. OPSCART_TEST_EXPECT_RULE (token,
// route, volume or none) optionally asserts the outcome.
const (
	liveMaxPods       = 3
	liveMaxContainers = 6
	liveReadTimeout   = 8 * time.Second
	liveTotalTimeout  = 2 * time.Minute
)

type liveSettings struct {
	context, namespace, kind, workload, expect string
}

func TestLiveLocalInvestigation(t *testing.T) {
	if os.Getenv("OPSCART_RUN_LOCAL_INVESTIGATION") != "1" {
		t.Skip("set OPSCART_RUN_LOCAL_INVESTIGATION=1 to run against a local Minikube cluster")
	}
	settings, err := parseLiveSettings(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	counter := &localProviderCounter{}
	srv := &server{logsEnabled: logPreviewEnabledFromEnv(), podLogReader: readPodLogs, aiProvider: counter,
		logTransmission: aianalysis.LogTransmissionOff}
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
	t.Logf("target: context=%s (local minikube verified) namespace=%s workload=%s/%s pods=%d examined=%d",
		settings.context, settings.namespace, subject.WorkloadKind, subject.WorkloadName, len(pods), min(len(pods), liveMaxPods))

	identities := newOwnerResolver(client, nil)
	var rules []string
	for i, pod := range pods[:min(len(pods), liveMaxPods)] {
		t.Logf("pod %d: %s phase=%s", i+1, pod.Name, pod.Status.Phase)
		checkLiveIdentity(t, identities.identify(pod), subject)
		reportEvents(t, ctx, client, pod)
		reads, collection := liveReads(t, ctx, srv, client, pod)
		d, err := diagnoseLocalLogs(subject, pod, reads, time.Now().UTC())
		if err != nil {
			t.Fatalf("local diagnosis rejected the evidence: %v", err)
		}
		reportReadings(t, reads, d, &collection)
		for j := range reads {
			reads[j].data = nil // no log bytes outlive the report
		}
		t.Logf("  evidence collection: %s", collection)
		reportDiagnosis(t, d)
		rules = append(rules, d.Rule)
	}

	t.Logf("provider calls: %d; api requests: %d (all GET; secret or configmap reads: 0)", counter.calls, guard.count())
	if counter.calls != 0 {
		t.Fatalf("an AI provider was called %d times", counter.calls)
	}
	if v := guard.violations(); len(v) > 0 {
		t.Fatalf("non-read-only requests were refused: %s", strings.Join(v, ", "))
	}
	checkExpectation(t, settings.expect, rules)
}

// checkLiveIdentity requires the dashboard's own ownership resolution to
// name the pod as the workload it was resolved from: a standalone Pod by
// its exact name, a Deployment pod by its Deployment.
func checkLiveIdentity(t *testing.T, id ownership.Identity, subject investigation.Target) {
	t.Helper()
	workload, tracking := investigationIdentityLabels(id, subject.WorkloadName)
	t.Logf("  identity: %s/%s evidence=%s gap=%q workload=%s tracking=%q", id.Kind, id.Name, id.Evidence, id.Gap, workload, tracking)
	if id.Kind != subject.WorkloadKind || id.Evidence == ownership.Unknown || id.Evidence == ownership.Partial ||
		(subject.WorkloadKind == ownership.KindPod) != id.Standalone() {
		t.Fatalf("resolved identity %s/%s (%s) does not match %s/%s", id.Kind, id.Name, id.Evidence, subject.WorkloadKind, subject.WorkloadName)
	}
	if subject.WorkloadKind != ownership.KindPod && (id.Name != subject.WorkloadName || id.UID != subject.WorkloadUID) {
		t.Fatalf("resolved %s/%s uid=%s, want %s uid=%s", id.Kind, id.Name, id.UID, subject.WorkloadName, subject.WorkloadUID)
	}
}

func parseLiveSettings(getenv func(string) string) (liveSettings, error) {
	s, err := parseLiveTarget(getenv)
	if err != nil {
		return s, err
	}
	s.expect = getenv("OPSCART_TEST_EXPECT_RULE")
	switch {
	case getenv("OPSCART_TEST_ALLOW_LOGS") != "true":
		return s, errors.New("set OPSCART_TEST_ALLOW_LOGS=true to permit bounded container log reads")
	case s.expect != "" && !slices.Contains([]string{"token", "route", "volume", "none"}, s.expect):
		return s, errors.New("OPSCART_TEST_EXPECT_RULE must be token, route, volume or none")
	}
	return s, nil
}

// parseLiveTarget reads the explicit context, namespace and workload that
// every live harness requires, and refuses a provider key.
func parseLiveTarget(getenv func(string) string) (liveSettings, error) {
	s := liveSettings{context: getenv("OPSCART_TEST_CONTEXT"), namespace: getenv("OPSCART_TEST_NAMESPACE"),
		kind: getenv("OPSCART_TEST_WORKLOAD_KIND"), workload: getenv("OPSCART_TEST_WORKLOAD")}
	if kind, name, ok := strings.Cut(s.workload, "/"); ok {
		if s.kind != "" && !strings.EqualFold(s.kind, kind) {
			return s, fmt.Errorf("OPSCART_TEST_WORKLOAD names kind %q but OPSCART_TEST_WORKLOAD_KIND is %q", kind, s.kind)
		}
		s.kind, s.workload = kind, name
	}
	switch strings.ToLower(s.kind) {
	case "", "deployment":
		s.kind = "Deployment"
	case "pod":
		s.kind = "Pod"
	default:
		return s, fmt.Errorf("workload kind %q is not supported; use Deployment or Pod", s.kind)
	}
	switch {
	case s.context == "":
		return s, errors.New("set OPSCART_TEST_CONTEXT: the current context is never used")
	case s.namespace == "" || s.workload == "":
		return s, errors.New("set OPSCART_TEST_NAMESPACE and OPSCART_TEST_WORKLOAD")
	case getenv("OPSCART_AI_API_KEY") != "":
		return s, errors.New("unset OPSCART_AI_API_KEY: this harness uses no AI provider")
	}
	return s, nil
}

// liveClient loads only the named context and wraps the transport in the
// read-only guard.
func liveClient(t *testing.T, name string, guard *readOnlyGuard) (kubernetes.Interface, string) {
	t.Helper()
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	raw, err := rules.Load()
	if err != nil {
		t.Fatalf("loading kubeconfig: %v", err)
	}
	if _, ok := raw.Contexts[name]; !ok {
		t.Fatalf("context %q is not in the kubeconfig", name)
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, name, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
	if err != nil {
		t.Fatalf("context %q: %v", name, err)
	}
	cfg.Timeout, cfg.QPS, cfg.Burst = liveReadTimeout, 5, 10
	cfg.WrapTransport = guard.wrap
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("context %q: %v", name, err)
	}
	return client, cfg.Host
}

// verifyMinikube requires a loopback or private API server address and nodes
// that all carry Minikube's node label.
func verifyMinikube(t *testing.T, ctx context.Context, client kubernetes.Interface, host string) {
	t.Helper()
	u, err := url.Parse(host)
	if err != nil {
		t.Fatalf("API server address: %v", err)
	}
	ip := net.ParseIP(u.Hostname())
	if !(u.Hostname() == "localhost" || ip != nil && (ip.IsLoopback() || ip.IsPrivate())) {
		t.Fatal("the context's API server is not a local address; refusing to run")
	}
	nodes, err := client.CoreV1().Nodes().List(ctx, metav1.ListOptions{Limit: 10})
	if err != nil {
		t.Fatalf("listing nodes: %v", err)
	}
	if len(nodes.Items) == 0 {
		t.Fatal("the cluster reports no nodes")
	}
	for _, n := range nodes.Items {
		if n.Labels["minikube.k8s.io/name"] == "" {
			t.Fatal("a node lacks the minikube.k8s.io/name label; refusing to run outside Minikube")
		}
	}
}

// resolveLiveTarget returns the subject and its pods, newest first.
func resolveLiveTarget(t *testing.T, ctx context.Context, client kubernetes.Interface, s liveSettings) (investigation.Target, []*corev1.Pod) {
	t.Helper()
	subject := investigation.Target{Cluster: s.context, Namespace: s.namespace, WorkloadKind: s.kind}
	if s.kind == "Pod" {
		pod, err := client.CoreV1().Pods(s.namespace).Get(ctx, s.workload, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Pod %s/%s could not be resolved: %v", s.namespace, s.workload, err)
		}
		if err := standalonePod(pod); err != nil {
			t.Fatal(err)
		}
		subject.WorkloadName, subject.WorkloadUID = pod.Name, string(pod.UID)
		return subject, []*corev1.Pod{pod}
	}
	deploy, err := client.AppsV1().Deployments(s.namespace).Get(ctx, s.workload, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Deployment %s/%s could not be resolved: %v", s.namespace, s.workload, err)
	}
	subject.WorkloadName, subject.WorkloadUID = deploy.Name, string(deploy.UID)
	selector, err := metav1.LabelSelectorAsSelector(deploy.Spec.Selector)
	if err != nil || selector.Empty() {
		t.Fatalf("Deployment %s has no usable selector", deploy.Name)
	}
	list, err := client.CoreV1().Pods(s.namespace).List(ctx, metav1.ListOptions{LabelSelector: selector.String(), Limit: 50})
	if err != nil {
		t.Fatalf("listing pods: %v", err)
	}
	owners := map[string]bool{}
	var pods []*corev1.Pod
	for i := range list.Items {
		pod := &list.Items[i]
		ref := metav1.GetControllerOf(pod)
		if ref == nil || ref.Kind != "ReplicaSet" {
			continue
		}
		owned, seen := owners[ref.Name]
		if !seen {
			rs, err := client.AppsV1().ReplicaSets(s.namespace).Get(ctx, ref.Name, metav1.GetOptions{})
			owned = err == nil && rs.UID == ref.UID && metav1.IsControlledBy(rs, deploy)
			owners[ref.Name] = owned
		}
		if owned {
			pods = append(pods, pod)
		}
	}
	if len(pods) == 0 {
		t.Fatalf("no pods owned by Deployment %s were found", deploy.Name)
	}
	sort.SliceStable(pods, func(i, j int) bool {
		return pods[j].CreationTimestamp.Before(&pods[i].CreationTimestamp)
	})
	return subject, pods
}

// standalonePod accepts only a pod with no owner references: a controlled pod
// must be investigated as its controller, which is never guessed.
func standalonePod(pod *corev1.Pod) error {
	if len(pod.OwnerReferences) == 0 {
		return nil
	}
	var owners []string
	for _, ref := range pod.OwnerReferences {
		owners = append(owners, ref.Kind+"/"+ref.Name)
	}
	return fmt.Errorf("Pod %s is not standalone (owned by %s); investigate its owner instead", pod.Name, strings.Join(owners, ", "))
}

// liveRun is one distinct run of a container that a log read can serve.
type liveRun struct {
	recency     investigation.Recency
	previous    bool
	containerID string
}

// liveRuns lists the distinct readable runs of a container, previous first,
// each with the container ID the pod status reports for it. The kubelet
// serves a current read from the running container, else the terminated one,
// else the last terminated run, and a previous read from the last terminated
// run. So while a container waits to restart, a current read would return
// the previous run again: no current run is listed, and note says why.
func liveRuns(status corev1.ContainerStatus) (runs []liveRun, note string) {
	if last := status.LastTerminationState.Terminated; last != nil && last.ContainerID != "" {
		runs = append(runs, liveRun{recency: investigation.RecencyPrevious, previous: true, containerID: last.ContainerID})
	}
	current := ""
	switch st := status.State; {
	case st.Running != nil:
		current = status.ContainerID
	case st.Terminated != nil:
		current = st.Terminated.ContainerID
	case st.Waiting != nil:
		note = "no current run (waiting: " + warRoomAIReason(st.Waiting.Reason) + "); a current read would return the previous run"
	}
	switch {
	case current == "" && note == "":
		note = "current run identity not reported"
	case current != "" && slices.ContainsFunc(runs, func(r liveRun) bool { return r.containerID == current }):
		note = "current and previous status name the same container; read once"
	case current != "":
		runs = append(runs, liveRun{recency: investigation.RecencyCurrent, containerID: current})
	}
	return runs, note
}

// runIdentity is what must not change between the status a read was planned
// from and the status after it, for the read to be attributed to its run.
func runIdentity(status corev1.ContainerStatus) string {
	last := ""
	if t := status.LastTerminationState.Terminated; t != nil {
		last = t.ContainerID
	}
	return fmt.Sprintf("%d|%s|%s", status.RestartCount, status.ContainerID, last)
}

type liveCollection struct {
	reads, unavailable, unattributed, omitted int
	notes                                     []string
}

func (c liveCollection) String() string {
	state := "complete"
	if c.unavailable > 0 || c.unattributed > 0 || c.omitted > 0 {
		state = "partial"
	}
	s := fmt.Sprintf("%s (attributed reads=%d, unavailable=%d, unattributed=%d, unclassifiable records=%d)",
		state, c.reads, c.unavailable, c.unattributed, c.omitted)
	if len(c.notes) > 0 {
		s += "; " + strings.Join(c.notes, "; ")
	}
	return s
}

func containerStatuses(pod *corev1.Pod) map[string]corev1.ContainerStatus {
	statuses := map[string]corev1.ContainerStatus{}
	for _, s := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		statuses[s.Name] = s
	}
	return statuses
}

// liveReads reads each container's distinct runs through the dashboard's
// bounded reader, then keeps only reads whose run identity is unchanged in a
// fresh read of the same pod UID.
func liveReads(t *testing.T, ctx context.Context, srv *server, client kubernetes.Interface, pod *corev1.Pod) ([]localLogRead, liveCollection) {
	t.Helper()
	var c liveCollection
	before := containerStatuses(pod)
	containers := slices.Concat(pod.Spec.InitContainers, pod.Spec.Containers)
	var reads []localLogRead
	for _, ctr := range containers[:min(len(containers), liveMaxContainers)] {
		status, known := before[ctr.Name]
		if !known {
			c.notes = append(c.notes, ctr.Name+": status not reported")
			continue
		}
		runs, note := liveRuns(status)
		if note != "" {
			c.notes = append(c.notes, ctr.Name+": "+note)
		}
		for _, run := range runs {
			opts := &corev1.PodLogOptions{Container: ctr.Name, Previous: run.previous, Timestamps: true,
				TailLines: int64Pointer(investigationLogTailLines), LimitBytes: int64Pointer(investigationLogMaxBytes)}
			readCtx, cancel := context.WithTimeout(ctx, liveReadTimeout)
			data, err := srv.podLogReader(readCtx, client, pod.Namespace, pod.Name, opts)
			cancel()
			if err != nil {
				c.unavailable++
				c.notes = append(c.notes, fmt.Sprintf("%s %s: %s", ctr.Name, run.recency, liveReadFailure(err)))
				continue
			}
			reads = append(reads, localLogRead{container: ctr.Name, containerID: run.containerID, recency: run.recency,
				data: data, truncated: int64(len(data)) >= investigationLogMaxBytes, collectedAt: time.Now().UTC()})
		}
	}
	after, err := client.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil || after.UID != pod.UID {
		c.unattributed += len(reads)
		c.notes = append(c.notes, "pod replaced or unreadable after the reads; no read attributed")
		return nil, c
	}
	now := containerStatuses(after)
	kept := reads[:0]
	for _, r := range reads {
		if runIdentity(now[r.container]) != runIdentity(before[r.container]) {
			c.unattributed++
			c.notes = append(c.notes, r.container+" restarted during the read; "+string(r.recency)+" read not attributed")
			continue
		}
		kept = append(kept, r)
	}
	c.reads = len(kept)
	return kept, c
}

func liveReadFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case strings.Contains(err.Error(), "previous terminated container"):
		return "previous run not retained"
	case strings.Contains(err.Error(), "waiting to start"):
		return "container not started"
	}
	return "read failed"
}

// reportEvents prints the pod's warning events by reason and any probe HTTP
// status. Probe failures are kubelet evidence; they are never converted into
// log observations, so they cannot reach the route rule.
func reportEvents(t *testing.T, ctx context.Context, client kubernetes.Interface, pod *corev1.Pod) {
	t.Helper()
	sel := fields.Set{"involvedObject.uid": string(pod.UID)}.AsSelector().String()
	list, err := client.CoreV1().Events(pod.Namespace).List(ctx, metav1.ListOptions{FieldSelector: sel, Limit: 100})
	if err != nil {
		t.Logf("  events: unavailable (%s)", liveReadFailure(err))
		return
	}
	reasons, probes := map[string]int32{}, map[string]int32{}
	for _, ev := range list.Items {
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		reasons[warRoomAIReason(ev.Reason)] += max(ev.Count, 1)
		if m := probeHTTPStatus.FindStringSubmatch(ev.Message); m != nil {
			probes[strings.ToLower(m[1])+" probe HTTP "+m[2]] += max(ev.Count, 1)
		}
	}
	var restarts int32
	for _, s := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		restarts += s.RestartCount
	}
	t.Logf("  cluster evidence: restarts=%d warning_events=%s probe_failures=%s", restarts, countList(reasons), countList(probes))
	if len(probes) > 0 {
		t.Logf("  note: probe failures are not log evidence; probe diagnosis is outside this phase (DI-03)")
	}
}

func countList(m map[string]int32) string {
	if len(m) == 0 {
		return "none"
	}
	var parts []string
	for k, v := range m {
		parts = append(parts, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// shortID shows enough of a container ID to tell runs apart.
func shortID(id string) string {
	if _, rest, ok := strings.Cut(id, "://"); ok {
		id = rest
	}
	return id[:min(len(id), 12)]
}

// reportReadings prints what each read yielded: its run, sizes, fixed
// categories, failure block and excerpt sizes, and observation counts. No
// content.
func reportReadings(t *testing.T, reads []localLogRead, d localLogDiagnosis, c *liveCollection) {
	t.Helper()
	for i, r := range reads {
		reading := d.Readings[i]
		c.omitted += reading.Omitted
		var categories []string
		counts, _ := classifyLogSignals(r.data)
		for _, cat := range logSignalCategoryOrder {
			if counts[cat] > 0 {
				categories = append(categories, fmt.Sprintf("%s=%d", cat, counts[cat]))
			}
		}
		if len(categories) == 0 {
			categories = []string{"none"}
		}
		excerpt := failureContextExcerpt(r.data)
		kinds := map[string]int32{}
		for _, o := range reading.Observations {
			label := fmt.Sprintf("status_%d", o.Status)
			if o.Detail.Outbound {
				label += "_outbound"
			}
			if o.Detail.Expiry != investigation.ExpiryNone {
				label += "_expiry_" + string(o.Detail.Expiry)
			}
			kinds[label]++
		}
		t.Logf("  read container=%s run=%s container_id=%s bytes=%d lines=%d truncated=%v",
			r.container, r.recency, shortID(r.containerID), len(r.data), reading.Lines, r.truncated)
		t.Logf("    categories: %s", strings.Join(categories, ", "))
		t.Logf("    failure blocks=%d excerpt_bytes=%d withheld=%s excerpt_truncated=%v",
			len(selectFailureBlocks(r.data).Blocks), len(excerpt.Text), withheldList(excerpt.Withheld), excerpt.Truncated)
		t.Logf("    observations=%d (%s) omitted=%d undated=%d", len(reading.Observations), countList(kinds), reading.Omitted, reading.Undated)
	}
}

func withheldList(reasons []string) string {
	if len(reasons) == 0 {
		return "none"
	}
	return strings.Join(reasons, "+")
}

// reportDiagnosis separates what the rule concluded from what the collected
// evidence cannot establish. Those limitations are not collection failures.
func reportDiagnosis(t *testing.T, d localLogDiagnosis) {
	t.Helper()
	if d.Rule == "" {
		t.Logf("  diagnosis: none — no supported local rule applies to the %d collected observations", len(d.Case.Evidence))
		return
	}
	r := d.Result
	validation := "ok"
	if err := r.Validate(); err != nil {
		validation = "rejected: " + err.Error()
	}
	t.Logf("  diagnosis: rule=%s outcome=%s result_validation=%s", d.Rule, r.Outcome, validation)
	var limits []investigation.Gap
	for _, f := range r.Findings {
		t.Logf("    finding %s %s basis=%s strength=%s", f.ID, f.Code, f.Basis, f.Strength)
		t.Logf("      %s", f.Summary)
		limits = append(limits, f.Limits...)
	}
	for _, rec := range r.Recommendations {
		t.Logf("    %s %s: %s", rec.Kind, rec.Code, rec.Summary)
		limits = append(limits, rec.Limits...)
	}
	t.Logf("    unresolved diagnostic limitations (what the collected evidence cannot establish): %s",
		gapList(append(limits, r.Gaps...)))
}

func gapList(gaps []investigation.Gap) string {
	var codes []string
	for _, g := range gaps {
		if !slices.Contains(codes, string(g.Code)) {
			codes = append(codes, string(g.Code))
		}
	}
	if len(codes) == 0 {
		return "none"
	}
	return strings.Join(codes, ",")
}

func checkExpectation(t *testing.T, expect string, rules []string) {
	t.Helper()
	switch {
	case expect == "":
	case expect == "none" && slices.ContainsFunc(rules, func(r string) bool { return r != "" }):
		t.Fatalf("expected no matching rule, got %v", rules)
	case expect != "none" && !slices.Contains(rules, expect):
		t.Fatalf("expected rule %s, got %v", expect, rules)
	}
}

// readOnlyGuard refuses any request that is not a GET, and any request for
// Secrets or ConfigMaps, before it leaves the process. With noLogs it also
// refuses container log reads; logs counts the log requests it saw.
type readOnlyGuard struct {
	mu       sync.Mutex
	noLogs   bool
	requests int
	logs     int
	refused  []string
}

func (g *readOnlyGuard) wrap(rt http.RoundTripper) http.RoundTripper {
	return roundTripFunc(func(req *http.Request) (*http.Response, error) {
		g.mu.Lock()
		g.requests++
		path := strings.ToLower(req.URL.Path)
		log := strings.HasSuffix(path, "/log")
		if log {
			g.logs++
		}
		bad := req.Method != http.MethodGet || strings.Contains(path, "/secrets") || strings.Contains(path, "/configmaps") ||
			(g.noLogs && log)
		if bad {
			g.refused = append(g.refused, req.Method+" "+logsignal.Route(req.URL.Path))
		}
		g.mu.Unlock()
		if bad {
			return nil, errors.New("refused by the read-only guard")
		}
		return rt.RoundTrip(req)
	})
}

func (g *readOnlyGuard) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.requests
}

func (g *readOnlyGuard) logRequests() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.logs
}

func (g *readOnlyGuard) violations() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.refused)
}
