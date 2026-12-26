package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/store"
)

// gapHarness serves log as the previous run of a container that exited 1.
func gapHarness(t *testing.T, log *kubeletLog) (*localHarness, *corev1.Pod) {
	pod := backoffPod("trace-1", "uid-trace-1")
	last := pod.Status.ContainerStatuses[0].LastTerminationState.Terminated
	last.StartedAt = metav1.NewTime(log.at)
	last.FinishedAt = metav1.NewTime(log.at.Add(time.Duration(log.n) * time.Millisecond).Truncate(time.Second).Add(time.Second))
	h := singleCluster(t, pod)
	h.srv.podLogReader = logServer(log.Bytes, func(*corev1.PodLogOptions) { h.reads = append(h.reads, "") })
	return h, pod
}

func TestAnalysisAcrossAGap(t *testing.T) {
	startup := []string{"Traceback (most recent call last):", `  File "/srv/app.py", line 8, in connect`, "ConnectionRefusedError: connection to db-primary:5432 refused"}
	recent := []string{"ERROR Failed to open ledger /data/ledger.db: permission denied"}
	const gapNote = "Beginning and recent tail analyzed. Intermediate records were not examined."
	cases := []struct {
		name          string
		head, tail    []string
		leads         string // in the primary summary
		earlier, last bool   // the leading failure is the earlier one; an earlier one is unranked
		absent        string
	}{
		{"recent failure leads", startup, recent, "ledger", false, true, "ConnectionRefusedError"},
		{"earlier failure leads when the tail has none", startup, nil, "ConnectionRefusedError", true, false, ""},
		{"a shutdown message is not a recent failure", startup, []string{"INFO Shutting down", "ERROR Failed to close consumer during shutdown: timeout"}, "ConnectionRefusedError", true, false, ""},
		{"recovery beyond the gap is not applied", startup, []string{"INFO connection to db-primary:5432 established successfully"}, "ConnectionRefusedError", true, false, "recovered"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
			log.add("INFO connecting with password=" + logSentinel)
			log.add(tc.head...)
			log.fill(12000, 100)
			log.add(tc.tail...)
			h, pod := gapHarness(t, log)
			form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
			w := h.post("lab", form, nil)
			v := decodeView(t, w)
			c := v.Logs.Coverage
			if v.Primary == nil || v.Primary.Code != "application_failure_reported" || !strings.Contains(v.Primary.Summary, tc.leads) {
				t.Fatalf("primary %+v", v.Primary)
			}
			if c.Requests != 2 || c.Complete || c.Gap != gapUnexamined || c.EarlierLeads != tc.earlier || (c.Unranked == 1) != tc.last {
				t.Fatalf("coverage %+v", c)
			}
			for _, r := range v.Relations {
				if r.Kind != string(investigation.RelationPossible) && tc.earlier {
					t.Fatalf("a failure before the gap is related as %s to the exit", r.Kind)
				}
			}
			body := h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String()
			if strings.Contains(w.Body.String()+body, logSentinel) || strings.Contains(w.Body.String()+body, "INFO batch item") {
				t.Fatal("log content left the analysis")
			}
			text := panelText(body)
			if !strings.Contains(text, gapNote) || strings.Contains(text, "Complete available log") ||
				strings.Contains(text, "not shown to have lasted or to have ended the run") != tc.earlier || tc.absent != "" && strings.Contains(text, tc.absent) {
				t.Fatalf("panel text %s", text)
			}
		})
	}
}

// The same uncaught failure supports the exit when it ends a verified log,
// and does not when the records after it were not read.
func TestExitSupportNeedsTheLogsEnd(t *testing.T) {
	trace := []string{"Traceback (most recent call last):", `  File "/srv/app.py", line 8, in <module>`, `    order = os.environ["ORDER_ID"]`,
		`  File "/usr/lib/python3.12/os.py", line 714, in __getitem__`, "    raise KeyError(key) from None", "KeyError: 'ORDER_ID'"}
	relation := func(fill int) string {
		log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
		log.add(trace...)
		log.fill(fill, 100)
		h, pod := gapHarness(t, log)
		v := decodeView(t, h.post("lab", analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil))
		if len(v.Relations) == 0 {
			t.Fatalf("no relation: %+v", v.Primary)
		}
		return v.Relations[0].Kind
	}
	if got := relation(0); got != string(investigation.RelationSupported) {
		t.Fatalf("complete log: %s", got)
	}
	if got := relation(12000); got != string(investigation.RelationPossible) {
		t.Fatalf("log with a gap: %s", got)
	}
}

// Two halves of unrelated reports on either side of a gap stay apart, and
// observations left out of the diagnosis stay available with it.
func TestObserveReadKeepsSegmentsApart(t *testing.T) {
	head := &kubeletLog{at: logT0}
	head.add("INFO starting", "ERROR request failed", "java.lang.IllegalStateException: ledger is closed", "    at a.B.c(B.java:1)")
	tail := &kubeletLog{at: logT0.Add(time.Hour)}
	tail.add("    at x.Y.z(Y.java:9)", "Caused by: java.net.UnknownHostException: queue.internal", "    at x.Y.q(Y.java:10)", "INFO idle",
		"ERROR Failed to open ledger /data/ledger.db: permission denied")
	pod := backoffPod("trace-1", "uid-trace-1")
	target := investigation.Target{Cluster: "lab", Namespace: "lab", PodName: pod.Name, PodUID: string(pod.UID), Container: "trace",
		Recency: investigation.RecencyPrevious, Run: investigation.Run{ContainerID: "containerd://trace-1-11"}}
	read := localLogRead{container: "trace", containerID: "containerd://trace-1-11", collectedAt: logT0.Add(2 * time.Hour),
		coverage: &logCoverage{Gap: gapUnexamined}, segments: []logSegment{newLogSegment(head.Bytes(), true), newLogSegment(tail.Bytes(), false)}}
	c := investigation.Case{ID: "x", Target: investigation.Target{Cluster: "lab", Namespace: "lab"}, CapturedAt: logT0.Add(2 * time.Hour), AssessedAt: logT0.Add(2 * time.Hour)}
	got, err := observeRead(context.Background(), c, kubernetesEvidence{pod: pod}, read, target, "log1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.earlier) != 1 || got.earlier[0].Detail.Exception != "java.lang.IllegalStateException" || !got.earlier[0].Detail.Failure.Partial ||
		got.earlier[0].Detail.Failure.Chain != 1 {
		t.Fatalf("earlier %+v", got.earlier)
	}
	ids := map[string]bool{}
	for _, o := range append(got.earlier, got.Observations...) {
		if ids[o.ID] {
			t.Fatalf("duplicate observation %s", o.ID)
		}
		ids[o.ID] = true
		if f := o.Detail.Failure; o.Detail.Exception != "" && f.Outer != "" {
			t.Fatalf("reports joined across the gap: %+v", o.Detail)
		}
	}
	if len(got.Observations) == 0 || got.Lines != 9 {
		t.Fatalf("%d lines, observations %+v", got.Lines, got.Observations)
	}
}

// Later observations that report no failure never displace a leading earlier
// one, however many there are.
func TestEarlierLeadSurvivesTheObservationBound(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	log.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
	log.fill(12000, 100)
	for i := range 60 {
		log.add(`{"level":"error","method":"GET","path":"/orders/` + strings.Repeat("a", i%7+1) + `","status":404,"msg":"request completed"}`)
	}
	h, pod := gapHarness(t, log)
	v := decodeView(t, h.post("lab", analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11"), nil))
	if v.Primary == nil || !strings.Contains(v.Primary.Summary, "ledger") || !v.Logs.Coverage.EarlierLeads {
		t.Fatalf("primary %+v coverage %+v", v.Primary, v.Logs.Coverage)
	}
	obs := make([]investigation.Observation, 10)
	for i := range obs {
		obs[i].Status = i
	}
	var kept []int
	for _, o := range trimObservations(obs, 2, 5) {
		kept = append(kept, o.Status)
	}
	if got := trimObservations(obs, 0, 3); got[0].Status != 7 || !slices.Equal(kept, []int{0, 1, 7, 8, 9}) || len(trimObservations(obs, 4, 2)) != 2 {
		t.Fatalf("kept %v", kept)
	}
}

// What the reads could not cover reaches the panel, and is never called
// complete.
func TestPartialCoverageReachesThePanel(t *testing.T) {
	failure := "ERROR Failed to open ledger /data/ledger.db: permission denied"
	panel := func(log *kubeletLog, edit func(*corev1.ContainerStateTerminated)) (*logCoverage, string) {
		h, pod := gapHarness(t, log)
		edit(pod.Status.ContainerStatuses[0].LastTerminationState.Terminated)
		h = singleCluster(t, pod)
		h.srv.podLogReader = logServer(log.Bytes, nil)
		form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
		v := decodeView(t, h.post("lab", form, nil))
		return v.Logs.Coverage, panelText(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
	}
	t.Run("third read reaches its limit", func(t *testing.T) {
		log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
		log.fill(6000, 3000)
		log.add(failure)
		c, text := panel(log, func(*corev1.ContainerStateTerminated) {})
		if c.Requests != maxLogRequests || !c.NewestCut || !c.NewestUnverified || c.Complete ||
			!strings.Contains(text, "Recent records may be missing because the byte limit was reached.") || strings.Contains(text, "Complete available log") {
			t.Fatalf("coverage %+v panel %s", c, text)
		}
	})
	t.Run("startup records are not available", func(t *testing.T) {
		log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
		log.fill(20, 100)
		log.add(failure)
		c, text := panel(log, func(s *corev1.ContainerStateTerminated) { s.StartedAt = metav1.NewTime(log.at.Add(-47 * time.Minute)) })
		if !c.Complete || c.StartupMissing != 47*60 || !strings.Contains(text, "The earliest available record is 47 minutes after the run began.") ||
			strings.Contains(text, "rotat") {
			t.Fatalf("coverage %+v panel %s", c, text)
		}
	})
}

// When the deadline passes or the client leaves before the content is
// examined, nothing is concluded from it and the Kubernetes diagnosis stays.
func TestAnalysisStopsWithItsRequest(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	log.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
	log.fill(12000, 100)
	parts := []logSegment{newLogSegment(log.Bytes()[:logStartMaxBytes], true), newLogSegment(log.Bytes()[logStartMaxBytes:], false)}
	pod := backoffPod("trace-1", "uid-trace-1")
	ev := kubernetesEvidence{pod: pod, collectedAt: time.Now().UTC()}
	read := localLogRead{container: "trace", containerID: "containerd://trace-1-11", recency: investigation.RecencyPrevious, collectedAt: time.Now().UTC(),
		outcome: investigation.ReadLines, segments: parts, coverage: &logCoverage{Identity: identityVerified, Gap: gapUnexamined}}
	expired, cancelDeadline := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelDeadline()
	gone, leave := context.WithCancel(context.Background())
	leave()
	for name, ctx := range map[string]context.Context{"deadline": expired, "client left": gone} {
		d, err := diagnoseCombined(ctx, investigation.Target{Cluster: "lab", Namespace: "lab"}, ev,
			investigation.LogsRequested, []localLogRead{read}, time.Now().UTC())
		if err != nil || !d.Local.Matched || d.Reads[0].Outcome != investigation.ReadTimeout || d.Reads[0].Lines != 0 || len(d.Earlier) != 0 {
			t.Fatalf("%s: err %v, read %+v", name, err, d.Reads)
		}
		for _, o := range d.Case.Evidence {
			if strings.HasPrefix(o.ID, "log") {
				t.Fatalf("%s: observation %s survived", name, o.ID)
			}
		}
	}
}

// The same through the endpoint, when the reads use up the time.
func TestAnalysisDeadlineKeepsTheKubernetesDiagnosis(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	log.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
	h, pod := gapHarness(t, log)
	if got := newServer([]string{"lab"}, store.NullStore{}, 0, false).analysisTimeout; got != localAnalysisTimeout {
		t.Fatalf("a dashboard's analysis is bounded by %v", got)
	}
	h.srv.analysisTimeout = 100 * time.Millisecond
	h.srv.podLogReader = func(ctx context.Context, _ kubernetes.Interface, _, _ string, o *corev1.PodLogOptions) ([]byte, error) {
		<-ctx.Done() // the body arrives just as the time runs out
		return serveLog(log.Bytes(), o), nil
	}
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	v := decodeView(t, h.post("lab", form, nil))
	if v.Logs.Outcome != string(investigation.ReadTimeout) || v.Logs.Analyzed || len(v.App) != 0 || v.Primary == nil {
		t.Fatalf("logs %+v primary %+v", v.Logs, v.Primary)
	}
	text := panelText(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
	if !strings.Contains(text, "The Kubernetes diagnosis is unchanged.") || strings.Contains(text, "Complete available log") || strings.Contains(text, "ledger") {
		t.Fatalf("panel %s", text)
	}
}

func TestLogCoverageNotes(t *testing.T) {
	ok := logCoverage{Identity: identityVerified, Gap: gapNone}
	with := func(edit func(*logCoverage)) logCoverage { c := ok; edit(&c); return c }
	cases := []struct {
		name string
		c    logCoverage
		want string
	}{
		{"complete", with(func(c *logCoverage) { c.Complete = true }), "Complete available log captured."},
		{"complete but late", with(func(c *logCoverage) { c.Complete, c.StartupMissing = true, 47*60 }),
			"Complete available log captured. Startup evidence unavailable. The earliest available record is 47 minutes after the run began."},
		{"newest lines cut", with(func(c *logCoverage) {
			c.Tail, c.TailCut, c.NewestRead, c.NewestCut, c.NewestUnverified = tailRead, true, true, true, true
			c.Gap = gapUnexamined
		}), "Beginning, part of the recent tail and the newest lines analyzed. Intermediate records were not examined. Recent records may be missing because the byte limit was reached."},
		{"uncertain", with(func(c *logCoverage) { c.Tail, c.Gap = tailRead, gapUncertain }),
			"Beginning and recent tail analyzed. How they join could not be established, so records between them may be missing or counted twice."},
		{"changed", logCoverage{Identity: identityChanged, Requests: 1}, "The selected run changed during collection. Its logs were discarded."},
		{"failed read", logCoverage{Requests: 1}, ""},
	}
	for _, tc := range cases {
		if got := strings.Join(tc.c.notes(), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
