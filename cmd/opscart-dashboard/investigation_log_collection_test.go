package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
)

var logT0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func collect(t *testing.T, log []byte) ([]logSegment, logCoverage, []corev1.PodLogOptions) {
	t.Helper()
	var asked []corev1.PodLogOptions
	q := &logRequester{read: func(_ context.Context, o *corev1.PodLogOptions) ([]byte, error) {
		asked = append(asked, *o)
		return serveLog(log, o), nil
	}}
	segments, cov, err := q.collectRunLog(context.Background(), "app", false)
	if err != nil {
		t.Fatal(err)
	}
	if q.requests != len(asked) || q.requests > maxLogRequests {
		t.Fatalf("%d requests counted, %d made", q.requests, len(asked))
	}
	for _, o := range asked {
		if o.LimitBytes == nil || !o.Timestamps {
			t.Fatalf("unbounded or unstamped request %+v", o)
		}
	}
	return segments, cov, asked
}

func markers(segments []logSegment, names ...string) string {
	var out []string
	for _, name := range names {
		for _, s := range segments {
			if bytes.Contains(s.data, []byte(name)) {
				out = append(out, name)
				break
			}
		}
	}
	return strings.Join(out, " ")
}

func TestCollectRunLogWindows(t *testing.T) {
	sized := func(total int) []byte {
		l := &kubeletLog{at: logT0}
		for l.Len() < total-1024 {
			l.fill(1, 480)
		}
		l.add(strings.Repeat("z", total-l.Len()-32))
		if l.Len() != total {
			t.Fatalf("fixture is %d bytes, want %d", l.Len(), total)
		}
		return l.Bytes()
	}
	marked := func(rows, size int) []byte {
		l := &kubeletLog{at: logT0}
		l.add("MARK-START")
		l.fill(rows/2, size)
		l.add("MARK-MIDDLE")
		l.fill(rows-rows/2, size)
		l.add("MARK-FINAL")
		return l.Bytes()
	}
	limit := int(logStartMaxBytes)
	big := &kubeletLog{at: logT0}
	big.add("MARK-START", strings.Repeat("a", 40000))
	big.fill(3000, 100)
	big.add("MARK-FINAL")
	cases := []struct {
		name               string
		log                []byte
		requests, segments int
		complete, newest   bool // newest: the last record is verified
		gap, markers       string
	}{
		{"empty", nil, 1, 1, true, true, gapNone, ""},
		{"below the start limit", sized(limit - 1), 1, 1, true, true, gapNone, ""},
		{"exactly the start limit", sized(limit), 2, 1, true, true, gapNone, ""},
		{"above the start limit", sized(limit + 1), 2, 1, true, true, gapNone, ""},
		{"unterminated short log", append(marked(10, 50), "2026-01-01T00:01:00Z last words"...), 2, 1, true, true, gapNone, "MARK-START MARK-MIDDLE MARK-FINAL"},
		{"complete above both windows' overlap", marked(4500, 200), 2, 1, true, true, gapNone, "MARK-START MARK-MIDDLE MARK-FINAL"},
		{"tail overlaps the start", marked(5400, 100), 2, 1, true, true, gapNone, "MARK-START MARK-MIDDLE MARK-FINAL"},
		{"gap between start and tail", marked(50000, 100), 2, 2, false, true, gapUnexamined, "MARK-START MARK-FINAL"},
		{"tail loses the newest lines", marked(6000, 600), 3, 3, false, true, gapUnexamined, "MARK-START MARK-MIDDLE MARK-FINAL"},
		{"newest lines reach their limit too", marked(6000, 3000), 3, 3, false, false, gapUnexamined, "MARK-START"},
		{"records above 16 KiB", big.Bytes(), 2, 1, true, true, gapNone, "MARK-START MARK-FINAL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			segments, cov, asked := collect(t, tc.log)
			if len(asked) != tc.requests || len(segments) != tc.segments || cov.Complete != tc.complete ||
				cov.NewestUnverified == tc.newest || cov.Gap != tc.gap {
				t.Fatalf("requests %d segments %d coverage %+v", len(asked), len(segments), cov)
			}
			if got := markers(segments, "MARK-START", "MARK-MIDDLE", "MARK-FINAL"); got != tc.markers {
				t.Fatalf("markers %q, want %q", got, tc.markers)
			}
			if tc.complete && !bytes.Equal(segments[0].data, tc.log) {
				t.Fatalf("complete coverage of %d bytes returned %d", len(tc.log), len(segments[0].data))
			}
		})
	}
}

// Returning as many lines as were asked for is not completeness.
func TestCollectRunLogFullTailIsNotComplete(t *testing.T) {
	l := &kubeletLog{at: logT0}
	l.fill(20000, 100)
	segments, cov, _ := collect(t, l.Bytes())
	if full, _ := segments[1].records(); len(full) != int(logTailLines)-1 || segments[1].dropped != 1 || cov.Complete {
		t.Fatalf("%d tail records, coverage %+v", len(full), cov)
	}
}

// The newest lines, cut by their limit inside a tail that reached its own,
// are part of that tail and not a segment of their own.
func TestCollectRunLogCountsNoRecordTwice(t *testing.T) {
	l := &kubeletLog{at: logT0}
	l.fill(20000, 100)
	l.fill(300, 8000)
	segments, cov, asked := collect(t, l.Bytes())
	if len(asked) != 3 || len(segments) != 2 || !cov.NewestUnverified || !cov.NewestRead || cov.Complete {
		t.Fatalf("%d requests %d segments coverage %+v", len(asked), len(segments), cov)
	}
	seen := map[string]bool{}
	for _, s := range segments {
		records, _ := s.records()
		for _, r := range records {
			if seen[string(r)] {
				t.Fatalf("collected twice: %.80s", r)
			}
			seen[string(r)] = true
		}
	}
}

func TestCollectRunLogFailures(t *testing.T) {
	l := &kubeletLog{at: logT0}
	l.fill(6000, 600)
	for _, tc := range []struct {
		name     string
		fail     int // the request that fails
		empty    bool
		requests int
		note     string
	}{
		{"start fails", 1, false, 1, ""},
		{"tail fails", 2, false, 2, "The recent tail could not be read."},
		{"log rotated away before the tail", 2, true, 2, "The recent tail could not be read."},
		{"newest lines fail", 3, false, 3, "the newest lines could not be read."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := errors.New("unexpected EOF")
			q := &logRequester{}
			q.read = func(_ context.Context, o *corev1.PodLogOptions) ([]byte, error) {
				if q.requests == tc.fail {
					if tc.empty {
						return nil, nil
					}
					return []byte("2026-01-01T00:00:00Z ERROR partial body"), broken
				}
				return serveLog(l.Bytes(), o), nil
			}
			segments, cov, err := q.collectRunLog(context.Background(), "app", false)
			cov.Identity = identityVerified
			switch {
			case q.requests != tc.requests:
				t.Fatalf("%d requests", q.requests)
			case tc.fail == 1:
				if !errors.Is(err, broken) || segments != nil {
					t.Fatalf("err %v, %d segments", err, len(segments))
				}
				return
			case err != nil || cov.Complete || !cov.NewestUnverified || markers(segments, "partial body") != "":
				t.Fatalf("err %v coverage %+v", err, cov)
			}
			if notes := strings.Join(cov.notes(), " "); !strings.Contains(notes, tc.note) || strings.Contains(notes, "Complete") {
				t.Fatalf("notes %q", notes)
			}
		})
	}
}

// A body that breaks off is an error of the real client, never a short log.
func TestCollectRunLogBrokenBody(t *testing.T) {
	requests := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("2026-01-01T00:00:00Z INFO starting\n"))
	}))
	defer s.Close()
	client := kubernetes.NewForConfigOrDie(&rest.Config{Host: s.URL})
	srv := &server{podLogReader: readPodLogs}
	q := &logRequester{read: func(ctx context.Context, o *corev1.PodLogOptions) ([]byte, error) {
		return srv.readContainerLog(ctx, client, "ns", "pod", o)
	}}
	if segments, _, err := q.collectRunLog(context.Background(), "app", false); err == nil || segments != nil || requests != 1 {
		t.Fatalf("err %v, %d segments, %d requests", err, len(segments), requests)
	}
}

func TestLogRequestsStayWithinTheDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), localAnalysisTimeout)
	defer cancel()
	q := &logRequester{read: func(ctx context.Context, _ *corev1.PodLogOptions) ([]byte, error) {
		if d, ok := ctx.Deadline(); !ok || time.Until(d) > localAnalysisTimeout-identityReserve {
			t.Fatalf("deadline %v leaves no time to confirm the run", d)
		}
		return nil, context.Canceled
	}}
	if _, _, err := q.collectRunLog(ctx, "app", false); !errors.Is(err, context.Canceled) || q.requests != 1 {
		t.Fatalf("err %v after %d requests", err, q.requests)
	}
}

// runningPod runs app as execution app-now after app-prev ended.
func runningPod() *corev1.Pod {
	pod := fixturePod("lab", "api-1", "uid-api-1", nil, corev1.Container{Name: "app", Image: "app:1"})
	status := kubeRunningStatus("app", false, time.Minute, 3)
	status.LastTerminationState.Terminated = endedRun("Error", 1, 3*time.Minute, 2*time.Minute, "app-prev")
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{status}
	return pod
}

// ended moves the running execution to the previous one, times times.
func ended(pod *corev1.Pod, times int) {
	s := &pod.Status.ContainerStatuses[0]
	for i := range times {
		s.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: "Error", ExitCode: 1, ContainerID: s.ContainerID,
			StartedAt: s.State.Running.StartedAt, FinishedAt: ago(0)}
		s.RestartCount++
		s.ContainerID = "containerd://app-next" + string(rune('a'+i))
		s.State.Running = &corev1.ContainerStateRunning{StartedAt: ago(0)}
	}
}

func TestLocalAnalysisRunChanges(t *testing.T) {
	short := localLog("starting", "ERROR Failed to open ledger /data/ledger.db: permission denied")
	long := &kubeletLog{at: time.Now().Add(-time.Minute).UTC()}
	long.fill(3000, 100)
	long.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
	cases := []struct {
		name     string
		log      []byte
		change   func(pod *corev1.Pod, read int) // after each log request
		failGet  bool
		requests int
		retried  bool
		identity runIdentityCheck
		outcome  string
		run      string
	}{
		{"unchanged", short, nil, false, 1, false, identityVerified, "lines", "current"},
		{"selected run ended after one read", short, func(p *corev1.Pod, n int) {
			if n == 1 {
				ended(p, 1)
			}
		}, false, 2, true, identityVerified, "lines", "previous"},
		{"selected run is gone", short, func(p *corev1.Pod, n int) { ended(p, 2) }, false, 1, false, identityChanged, "unattributed", "current"},
		{"run changes again during the retry", short, func(p *corev1.Pod, n int) { ended(p, 1) }, false, 2, true, identityChanged, "unattributed", "current"},
		{"run changed across two reads", long.Bytes(), func(p *corev1.Pod, n int) {
			if n == 2 {
				ended(p, 1)
			}
		}, false, 2, false, identityChanged, "unattributed", "current"},
		{"pod replaced", short, func(p *corev1.Pod, _ int) { p.UID = "uid-other" }, false, 1, false, identityReplaced, "unattributed", "current"},
		{"pod cannot be read again", short, nil, true, 1, false, identityUnknown, "unattributed", "current"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pod := runningPod()
			h := singleCluster(t, pod)
			client, live, reads := h.clients["lab"], pod.DeepCopy(), 0
			client.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
				if tc.failGet && reads > 0 {
					return true, nil, errors.New("connection reset")
				}
				return true, live.DeepCopy(), nil
			})
			var asked []bool
			h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
				reads++
				asked = append(asked, o.Previous)
				if tc.change != nil {
					tc.change(live, reads)
				}
				return serveLog(tc.log, o), nil
			}
			form := analysisForm(pod, "Pod/api-1", "app", "current", "containerd://app-now")
			v := decodeView(t, h.post("lab", form, nil))
			c := v.Logs.Coverage
			if c == nil || reads != tc.requests || c.Requests != reads || c.Retried != tc.retried || c.Identity != tc.identity ||
				v.Logs.Outcome != tc.outcome {
				t.Fatalf("reads %d logs %+v coverage %+v", reads, v.Logs, c)
			}
			if v.Logs.ContainerID != "containerd://app-now" {
				t.Fatalf("switched to execution %s", v.Logs.ContainerID)
			}
			if tc.outcome == "lines" && (v.Logs.Run != tc.run || !viewHasFinding(&v, "application_failure_reported")) {
				t.Fatalf("run %s, primary %+v", v.Logs.Run, v.Primary)
			}
			if tc.outcome != "lines" && (v.Logs.Analyzed || len(v.App) > 0 || c.Complete || c.FirstAt != nil) {
				t.Fatalf("discarded evidence was used: %+v", v.App)
			}
			if tc.retried && tc.identity == identityVerified && (asked[0] || !asked[1]) {
				t.Fatalf("the retry read previous=%v", asked)
			}
		})
	}
}

// Each execution's log reports its own failure. After a restart during the
// first read, only the selected execution's content may be used.
func TestLocalAnalysisNeverMixesExecutions(t *testing.T) {
	pod := runningPod()
	h := singleCluster(t, pod)
	live, reads := pod.DeepCopy(), 0
	h.clients["lab"].PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) { return true, live.DeepCopy(), nil })
	h.srv.podLogReader = func(_ context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
		if reads++; reads == 1 {
			ended(live, 1) // the container restarted before the kubelet answered
		}
		if o.Previous {
			return serveLog(localLog("ERROR Failed to open ledger /data/selected.db: permission denied"), o), nil
		}
		return serveLog(localLog("ERROR Failed to open ledger /data/successor.db: permission denied"), o), nil
	}
	w := h.post("lab", analysisForm(pod, "Pod/api-1", "app", "current", "containerd://app-now"), nil)
	v, body := decodeView(t, w), w.Body.String()
	if reads != 2 || !v.Logs.Coverage.Retried || v.Logs.ContainerID != "containerd://app-now" ||
		!strings.Contains(body, "selected.db") || strings.Contains(body, "successor.db") {
		t.Fatalf("%d reads: %s", reads, body)
	}
}

// A failing init container is analyzed itself, in its current or its
// previous run, and never the application waiting for it.
func TestLocalAnalysisOfInitContainer(t *testing.T) {
	for _, run := range []string{"current", "previous"} {
		t.Run(run, func(t *testing.T) {
			pod := fixturePod("lab", "api-1", "uid-api-1", []corev1.Container{{Name: "migrate", Image: "migrate:1"}}, corev1.Container{Name: "app", Image: "app:1"})
			pod.Status.Phase = corev1.PodPending
			status := waitingStatus("migrate", "CrashLoopBackOff", 3, endedRun("Error", 1, 3*time.Minute, 2*time.Minute, "migrate-prev"))
			if run == "current" {
				status = kubeRunningStatus("migrate", false, time.Minute, 3)
			}
			pod.Status.InitContainerStatuses = []corev1.ContainerStatus{status}
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "PodInitializing", 0, nil)}
			id := "containerd://migrate-prev"
			if run == "current" {
				id = status.ContainerID
			}
			h := singleCluster(t, pod)
			h.srv.podLogReader = logServer(func() []byte {
				return localLog("ERROR Failed to open ledger /data/ledger.db: permission denied")
			}, func(o *corev1.PodLogOptions) {
				if o.Container != "migrate" || o.Previous != (run == "previous") {
					t.Errorf("read %s previous=%v", o.Container, o.Previous)
				}
			})
			v := decodeView(t, h.post("lab", analysisForm(pod, "Pod/api-1", "migrate", run, id), nil))
			if !v.Logs.InitBlocking || v.Logs.Container != "migrate" || v.Logs.Run != run || !v.Logs.Coverage.Complete || !viewHasFinding(&v, "application_failure_reported") {
				t.Fatalf("logs %+v primary %+v", v.Logs, v.Primary)
			}
			notes, _ := logCoverageNotes(&v)
			if len(notes) == 0 || !strings.Contains(notes[0], "waiting for initialization") || !strings.Contains(notes[0], run+" run") {
				t.Fatalf("notes %q", notes)
			}
		})
	}
}

// A pod whose containers never ran offers nothing to read, and a request
// for a run it does not have makes no log request.
func TestLocalAnalysisNeverStarted(t *testing.T) {
	pod := fixturePod("lab", "api-1", "uid-api-1", nil, corev1.Container{Name: "app", Image: "app:missing"})
	pod.Status.Phase = corev1.PodPending
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{waitingStatus("app", "ImagePullBackOff", 0, nil)}
	h := singleCluster(t, pod)
	w := h.post("lab", analysisForm(pod, "Pod/api-1", "app", "current", "containerd://none"), nil)
	if w.Code != http.StatusConflict || h.readCount() != 0 {
		t.Fatalf("status %d, %d log requests", w.Code, h.readCount())
	}
	v := h.srv.pageLocalDiagnosis("lab", pod, newOwnerResolver(fake.NewSimpleClientset(pod), nil).identify(pod), nil, nil, time.Now())
	p := newIntelligencePanel(v, "image_pull_backoff", investigationPageData{ContainerName: "app"}, true)
	if p.Analysis.Unavailable != "No application logs are available because this container has not started." || p.State != "diagnosed" {
		t.Fatalf("state %s, unavailable %q", p.State, p.Analysis.Unavailable)
	}
	// Another container that did run does not stand in for it.
	pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: "proxy", Image: "proxy:1"})
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, kubeRunningStatus("proxy", true, time.Minute, 0))
	v = h.srv.pageLocalDiagnosis("lab", pod, newOwnerResolver(fake.NewSimpleClientset(pod), nil).identify(pod), nil, nil, time.Now())
	p = newIntelligencePanel(v, "image_pull_backoff", investigationPageData{ContainerName: "app"}, true)
	if !strings.HasPrefix(p.Analysis.NotStarted, "No application logs are available for container app because it has not started.") {
		t.Fatalf("note %q for targets %+v", p.Analysis.NotStarted, p.Analysis.Targets)
	}
}
