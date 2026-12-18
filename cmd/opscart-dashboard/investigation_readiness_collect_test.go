package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The complete path: a real synthetic scan, the executor, the client-go
// reader against a counting synthetic API, local classification,
// reassessment and presentation. Approval comes only from the harness's
// test-double authorizer.

// appLog is the app container's current log: a 401 token rejection five
// seconds before the 503 readiness failure, among unrelated records that
// carry sensitive markers.
var appLog = logLine(30, `{"level":"info","msg":"starting","api_key":"`+rSentinel+`"}`) +
	logLine(35, `{"level":"error","msg":"failed to acquire token","status":401,"detail":"`+rSentinel+`"}`) +
	logLine(36, `10.0.0.1 - - "GET /orders?key=`+rSentinel+` HTTP/1.1" 401 12`) +
	logLine(40, `readiness handler returning 503 for `+rSentinel)

func collectHarness(t *testing.T, body string) (*execHarness, *fakeAPI) {
	t.Helper()
	api := newFakeAPI(t)
	api.logReply = func(*http.Request) *http.Response { return textReply(http.StatusOK, body) }
	return guardHarness(t), api
}

func runCollect(ctx context.Context, h *execHarness, api *fakeAPI, req readinessRequest) readinessRun {
	d := h.deps()
	if !h.noReader {
		d.reader = readinessReaders(api.resolve, nil)
	}
	return executeReadiness(ctx, d, req)
}

// assertPrivate checks that nothing raw escapes the public result.
func assertPrivate(t *testing.T, r readinessRun, logged string) {
	t.Helper()
	b, err := json.Marshal(r.presentation())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{rSentinel, rPod, rUID, "cid-app", apiBearer, "exec-", logFindingIDPrefix} {
		if strings.Contains(string(b), s) || strings.Contains(logged, s) {
			t.Fatalf("%q escaped", s)
		}
	}
}

func wirePaths(api *fakeAPI) []string {
	var out []string
	for _, r := range api.requests() {
		out = append(out, strings.TrimPrefix(r.path, "/api/v1/namespaces/shop/pods/"+rPod))
	}
	return out
}

// GET pod, GET pod/log, GET pod. The 503 and the same run's 401 five
// seconds apart are correlated by time only; the cause stays unverified and
// the identity provider check is advice, never executed.
func TestReadinessCollectEndToEnd(t *testing.T) {
	var logged bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logged)
	h, api := collectHarness(t, appLog)
	r := runCollect(t.Context(), h, api, readinessRequestFixture())

	if r.stop != stopCollected || r.final == nil || r.final.Next == nil ||
		r.final.Next.Check != investigation.CheckIdentityProvider {
		t.Fatalf("stop %s final %+v", r.stop, r.final)
	}
	if got := wirePaths(api); !slices.Equal(got, []string{"", "/log", ""}) {
		t.Fatalf("requests %v", got)
	}
	for _, req := range api.requests() {
		if req.method != http.MethodGet || !req.bearer {
			t.Fatalf("request %+v", req)
		}
	}
	if q := api.requests()[1].query; q != "container=app&limitBytes=262144&timestamps=true" {
		t.Fatalf("query %s", q)
	}
	if r.usage != (readinessUsage{Steps: 3, Requests: 3, LogBytes: int64(len(appLog))}) || api.count() != 3 {
		t.Fatalf("usage %+v wire %d", r.usage, api.count())
	}
	if len(api.resolved) != 1 || api.resolved[0] != rCluster {
		t.Fatalf("contexts %v", api.resolved)
	}
	near, ok := runObservation(r, investigation.CodeFailuresProximate)
	token, _ := runObservation(r, investigation.CodeTokenRejected)
	if !ok || near.Interval != 5*time.Second || near.Strength != investigation.StrengthCorrelated ||
		!runHasGap(r, investigation.GapCauseUnverified) || token.Strength != investigation.StrengthReported ||
		!token.EvidenceAt.Equal(rat(35)) || token.Status != 401 {
		t.Fatalf("near %+v token %+v", near, token)
	}
	for _, code := range []investigation.Code{investigation.CodeExpiryReported, investigation.CodeExpirySimulated} {
		if _, ok := runObservation(r, code); ok {
			t.Fatalf("%s claimed", code)
		}
	}
	p := r.presentation()
	if p.Partial || p.Read != string(collectLines) || p.NextCheck != string(investigation.CheckIdentityProvider) {
		t.Fatalf("presentation %+v", p)
	}
	assertPrivate(t, r, logged.String())
	api.assertClosed(t)
	example, _ := json.MarshalIndent(p, "", "  ")
	t.Logf("presentation:\n%s", example)
}

// The reader is opened for the raw dashboard context, the unnamed one
// included, never the planner key.
func TestReadinessCollectRawContexts(t *testing.T) {
	for _, cluster := range []string{"", ":"} {
		h := newExecHarness(t, cluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("e1", 40)})
		api := newFakeAPI(t)
		api.logReply = func(*http.Request) *http.Response { return textReply(http.StatusOK, appLog) }
		req := readinessRequestFixture()
		req.cluster = cluster
		r := runCollect(t.Context(), h, api, req)
		if r.stop != stopCollected || len(api.resolved) != 1 || api.resolved[0] != cluster {
			t.Fatalf("%q: stop %s resolved %q", cluster, r.stop, api.resolved)
		}
		if _, ok := runObservation(r, investigation.CodeFailuresProximate); !ok {
			t.Fatalf("%q: bound finding lost", cluster)
		}
	}
}

// Every stop before collection opens no client and sends nothing.
func TestReadinessCollectNoRequests(t *testing.T) {
	ambiguous := readinessPodFixture()
	ambiguous.Status.ContainerStatuses[1].Ready = false
	unpinned := readinessPodFixture()
	unpinned.Status.ContainerStatuses[0].ContainerID = ""
	cases := []struct {
		name  string
		setup func(t *testing.T, h *execHarness, req *readinessRequest)
		stop  readinessStop
	}{
		{"missing approval", func(_ *testing.T, h *execHarness, _ *readinessRequest) { h.approved = false }, stopApprovalMissing},
		{"policy refusal", func(_ *testing.T, h *execHarness, _ *readinessRequest) { h.allow = false }, stopDenied},
		{"logs disabled", func(_ *testing.T, h *execHarness, _ *readinessRequest) { h.logs = false }, stopAdvice},
		{"stale scan", func(_ *testing.T, h *execHarness, _ *readinessRequest) { h.reporting = false }, stopNotReporting},
		{"events unavailable", func(t *testing.T, h *execHarness, _ *readinessRequest) {
			h.scan = readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, nil)
		}, stopInputRefused},
		{"changed episode", func(_ *testing.T, h *execHarness, _ *readinessRequest) {
			h.episode = investigation.Episode{FirstSeen: rat(40), Reopens: 1}
		}, stopEpisodeChanged},
		{"incomplete target", func(t *testing.T, h *execHarness, _ *readinessRequest) {
			h.scan = readinessScan(t, rCluster, []*corev1.Pod{unpinned}, []*corev1.Event{appProbe("one", 40)})
		}, stopTargetUnpinned},
		{"ambiguous probe", func(t *testing.T, h *execHarness, _ *readinessRequest) {
			h.scan = readinessScan(t, rCluster, []*corev1.Pod{ambiguous},
				[]*corev1.Event{kubeletEvent("one", "", rProbe503, rat(40))})
		}, stopPlannerDone},
		{"sufficient evidence", func(_ *testing.T, _ *execHarness, req *readinessRequest) {
			req.logs = []logFinding{token401()}
		}, stopAdvice},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, api := collectHarness(t, appLog)
			req := readinessRequestFixture()
			tc.setup(t, h, &req)
			r := runCollect(t.Context(), h, api, req)
			if r.stop != tc.stop || api.count() != 0 || len(api.resolved) != 0 || r.usage.Requests != 0 {
				t.Fatalf("stop %s wire %d resolved %d", r.stop, api.count(), len(api.resolved))
			}
		})
	}
}

// A decision revoked while the reader opens, before the read or before
// acceptance stops the run; a completed read is then discarded.
func TestReadinessCollectRevocation(t *testing.T) {
	t.Run("during open", func(t *testing.T) {
		h, api := collectHarness(t, appLog)
		d := h.deps()
		open := readinessReaders(api.resolve, nil)
		d.reader = func(c string, b *readinessBudget) (readinessReader, bool) {
			h.allow = false
			return open(c, b)
		}
		r := executeReadiness(t.Context(), d, readinessRequestFixture())
		if r.stop != stopDenied || api.count() != 0 {
			t.Fatalf("stop %s wire %d", r.stop, api.count())
		}
	})
	for _, tc := range []struct {
		name  string
		after int // revoke when the API answers this request
		wire  int
	}{{"before read", 1, 1}, {"before acceptance", 3, 3}} {
		t.Run(tc.name, func(t *testing.T) {
			h, api := collectHarness(t, appLog)
			api.hook = func(n int, _ *http.Request) {
				if n == tc.after {
					h.allow = false
				}
			}
			r := runCollect(t.Context(), h, api, readinessRequestFixture())
			if r.stop != stopDenied || r.final != nil || api.count() != tc.wire {
				t.Fatalf("stop %s wire %d", r.stop, api.count())
			}
			assertNoExecFindings(t, r)
		})
	}
}

// Failures before, during and after the read stop or degrade the run with
// fixed outcomes. Discarded evidence is never accepted.
func TestReadinessCollectFailures(t *testing.T) {
	replaced := readinessPodFixture()
	replaced.UID = "uid-pod-2"
	newRun := readinessPodFixture()
	newRun.Status.ContainerStatuses[0].ContainerID = "containerd://cid-app-2"
	restarted := readinessPodFixture()
	restarted.Status.ContainerStatuses[0].RestartCount = 1
	noStatus := readinessPodFixture()
	noStatus.Status.ContainerStatuses = noStatus.Status.ContainerStatuses[1:]
	denyPod := func(code int, reason metav1.StatusReason) func(int) *http.Response {
		return func(n int) *http.Response {
			if n == 1 {
				return statusReply(code, reason)
			}
			return nil
		}
	}
	cases := []struct {
		name     string
		setup    func(h *execHarness, api *fakeAPI)
		stop     readinessStop
		mismatch identityMismatch
		read     collectOutcome
		wire     int
	}{
		{"pod lookup denied", func(_ *execHarness, api *fakeAPI) {
			api.podReply = denyPod(http.StatusForbidden, metav1.StatusReasonForbidden)
		}, stopPrecheck, mismatchLookupDenied, collectSkipped, 1},
		{"pod not found", func(_ *execHarness, api *fakeAPI) {
			api.podReply = denyPod(http.StatusNotFound, metav1.StatusReasonNotFound)
		}, stopPrecheck, mismatchNotFound, collectSkipped, 1},
		{"status missing", func(_ *execHarness, api *fakeAPI) { api.pods = []*corev1.Pod{noStatus} },
			stopPrecheck, mismatchStatusUnknown, collectSkipped, 1},
		{"pod replaced", func(_ *execHarness, api *fakeAPI) {
			api.pods = []*corev1.Pod{readinessPodFixture(), replaced}
		}, stopPostcheck, mismatchPodReplaced, collectLines, 3},
		{"run replaced", func(_ *execHarness, api *fakeAPI) {
			api.pods = []*corev1.Pod{readinessPodFixture(), newRun}
		}, stopPostcheck, mismatchRunReplaced, collectLines, 3},
		{"restarted", func(_ *execHarness, api *fakeAPI) {
			api.pods = []*corev1.Pod{readinessPodFixture(), restarted}
		}, stopPostcheck, mismatchRestarted, collectLines, 3},
		{"log denied", func(_ *execHarness, api *fakeAPI) {
			api.logReply = func(*http.Request) *http.Response {
				return statusReply(http.StatusForbidden, metav1.StatusReasonForbidden)
			}
		}, stopCollected, mismatchNone, collectDenied, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, api := collectHarness(t, appLog)
			tc.setup(h, api)
			r := runCollect(t.Context(), h, api, readinessRequestFixture())
			if r.stop != tc.stop || r.mismatch != tc.mismatch || r.outcome != tc.read || api.count() != tc.wire {
				t.Fatalf("stop %s mismatch %s read %s wire %d", r.stop, r.mismatch, r.outcome, api.count())
			}
			if r.usage.Requests != api.count() {
				t.Fatalf("budget %d wire %d", r.usage.Requests, api.count())
			}
			if tc.stop != stopCollected {
				if r.final != nil || (tc.wire == 3 && !r.discarded) {
					t.Fatal("discarded read accepted")
				}
				assertNoExecFindings(t, r)
				return
			}
			if !runHasGap(r, investigation.GapLogDenied) || r.final.Next.Check != investigation.CheckReadinessDep {
				t.Fatalf("denial not fed back: %+v", r.final)
			}
			assertPrivate(t, r, "")
			api.assertClosed(t)
		})
	}
}

// Cancellation during the read discards it but still counts its bytes.
func TestReadinessCollectCanceled(t *testing.T) {
	h, api := collectHarness(t, appLog)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	api.hook = func(n int, _ *http.Request) {
		if n == 2 {
			cancel()
		}
	}
	r := runCollect(ctx, h, api, readinessRequestFixture())
	if r.stop != stopCanceled || r.outcome != collectCanceled || !r.discarded || r.final != nil ||
		api.count() != 2 || r.usage.LogBytes != int64(len(appLog)) {
		t.Fatalf("stop %s outcome %s wire %d usage %+v", r.stop, r.outcome, api.count(), r.usage)
	}
	api.assertClosed(t)
}

// A read that outlives its deadline is a timeout: no content is admitted,
// the run is still verified, and the read is not repeated.
func TestReadinessCollectDeadline(t *testing.T) {
	h, api := collectHarness(t, "")
	h.limits.total, h.limits.verifyReserve = 400*time.Millisecond, 200*time.Millisecond
	api.logReply = func(req *http.Request) *http.Response {
		return streamReply(http.StatusOK, io.NopCloser(&blockingBody{ctx: req.Context(),
			data: strings.NewReader(appLog)}), -1)
	}
	r := runCollect(t.Context(), h, api, readinessRequestFixture())
	if r.stop != stopNotRepeated || r.outcome != collectTimeout || api.count() != 3 {
		t.Fatalf("stop %s outcome %s wire %d", r.stop, r.outcome, api.count())
	}
	if _, ok := runObservation(r, investigation.CodeTokenRejected); ok {
		t.Fatal("content after the deadline accepted")
	}
	api.assertClosed(t)
}

// A read cut at its byte limit keeps its complete records and reports
// partial coverage; a line stamped after the attempt is not admitted.
func TestReadinessCollectPartial(t *testing.T) {
	t.Run("truncated", func(t *testing.T) {
		h, api := collectHarness(t, appLog+strings.Repeat(logLine(41, "padding"), 64))
		h.limits.bytes = 512
		r := runCollect(t.Context(), h, api, readinessRequestFixture())
		p := r.presentation()
		if r.outcome != collectTruncated || r.usage.LogBytes != 512 || !p.Partial || p.Omitted != 1 ||
			api.requests()[1].query != "container=app&limitBytes=512&timestamps=true" {
			t.Fatalf("outcome %s usage %+v presentation %+v", r.outcome, r.usage, p)
		}
		if _, ok := runObservation(r, investigation.CodeFailuresProximate); !ok {
			t.Fatal("complete record before the cut lost")
		}
	})
	t.Run("after attempt", func(t *testing.T) {
		late := logLine(70, `{"msg":"failed to acquire token","status":401}`)
		h, api := collectHarness(t, late)
		r := runCollect(t.Context(), h, api, readinessRequestFixture())
		p := r.presentation()
		if r.stop != stopCollected || p.Late != 1 || !p.Partial {
			t.Fatalf("stop %s presentation %+v", r.stop, p)
		}
		if _, ok := runObservation(r, investigation.CodeTokenRejected); ok {
			t.Fatal("line after the attempt admitted")
		}
	})
}

// Findings the caller already holds keep their IDs; the read's own IDs
// avoid them.
func TestReadinessCollectIDs(t *testing.T) {
	prior := token401()
	prior.id, prior.container, prior.containerID = "exec-signal-0", "proxy", "containerd://cid-proxy-1"
	read := logFinding{id: "exec-read", kind: investigation.KindLogRead, cluster: rCluster,
		namespace: rNamespace, podUID: rUID, container: "proxy", containerID: "containerd://cid-proxy-1",
		attemptedAt: rat(50), outcome: investigation.ReadEmpty}
	h, api := collectHarness(t, appLog)
	r := runCollect(t.Context(), h, api, readinessRequestFixture(prior, read))
	near, ok := runObservation(r, investigation.CodeFailuresProximate)
	if r.stop != stopCollected || !ok || !slices.Contains(near.Support, logFindingIDPrefix+"exec-signal-0.2") {
		t.Fatalf("stop %s near %+v", r.stop, near)
	}
}

// The production wiring has no trusted authorizer, and without a persistent
// store no episode source: it plans, and even a test-double approval cannot
// make it read.
func TestReadinessCollectProductionDeps(t *testing.T) {
	h, api := collectHarness(t, appLog)
	srv := &server{clusterList: []string{rCluster}, states: map[string]*dashboardState{},
		logsEnabled: true, kubeConfigFor: api.resolve}
	state := srv.getState(rCluster)
	state.scan, state.observation.CompletedAt = h.scan, time.Now()
	d := srv.readinessDeps()
	if d.authorize != nil || d.episode != nil {
		t.Fatal("untrusted source wired")
	}
	r := executeReadiness(t.Context(), d, readinessRequestFixture())
	if r.stop != stopApprovalMissing || r.initial.Next.Check != investigation.CheckCurrentLog {
		t.Fatalf("stop %s", r.stop)
	}
	d.authorize = func(investigation.Check, readinessPin) bool { return true }
	if r = executeReadiness(t.Context(), d, readinessRequestFixture()); r.stop != stopEpisodeUnavailable {
		t.Fatalf("stop %s", r.stop)
	}
	if api.count() != 0 || len(api.resolved) != 0 {
		t.Fatal("production wiring reached the API")
	}
}
