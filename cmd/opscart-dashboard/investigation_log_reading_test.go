package main

import (
	"context"
	"html"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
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
}

// Where the combined case is full, the failure outlasts later requests and
// each observation left out is counted.
func TestCombinedBoundKeepsTheFailure(t *testing.T) {
	for _, n := range []int{8, 21, 22, 23, 24, 31, 40} {
		log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
		log.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
		for i := range n {
			log.add(`{"level":"error","operation":"op_` + strings.Repeat("a", i+1) + `","dependency":"mailer","method":"POST","path":"/x","status":503,"direction":"outbound","msg":"request failed"}`)
		}
		pod := backoffPod("trace-1", "uid-trace-1")
		ev := kubernetesEvidence{pod: pod, collectedAt: time.Now().UTC()}
		for i := range 80 {
			ev.events = append(ev.events, podEventFor(pod, "event-"+strconv.Itoa(i), "Warning", "Unhealthy", "kubelet", "spec.containers{trace}",
				"Liveness probe failed: HTTP probe failed with statuscode: 500", 1, time.Duration(i)*time.Second))
		}
		read := localLogRead{container: "trace", containerID: "containerd://trace-1-11", recency: investigation.RecencyPrevious, collectedAt: time.Now().UTC(),
			outcome: investigation.ReadLines, segments: []logSegment{newLogSegment(log.Bytes(), false)}}
		d, err := diagnoseCombined(context.Background(), investigation.Target{Cluster: "lab", Namespace: "lab"}, ev,
			investigation.LogsRequested, []localLogRead{read}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		requests, failures := 0, 0
		for _, o := range d.Case.Evidence {
			switch o.Code {
			case investigation.CodeRequestFailed:
				requests++
			case investigation.CodeApplicationFailure:
				failures++
			}
		}
		if total := len(d.Case.Evidence) + len(d.Reads); total > maxKubernetesObservations || failures != 1 {
			t.Fatalf("%d requests: %d observations, %d failures", n, total, failures)
		}
		if left := n - requests; left != d.Omissions.Combined+d.Omissions.Requests || left != d.Reads[0].Omitted {
			t.Fatalf("%d requests: %d left out, counted %+v and %d", n, left, d.Omissions, d.Reads[0].Omitted)
		}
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

// Wherever the deadline falls, the answer holds all of the log diagnosis or
// only the Kubernetes diagnosis, and never a part of the first.
func TestDeadlineAnywhere(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	for range 400 {
		log.add("ERROR Failed to open ledger /data/ledger.db: permission denied", "INFO idle")
	}
	h, pod := gapHarness(t, log)
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	start := time.Now()
	if v := decodeView(t, h.post("lab", form, nil)); !v.Logs.Analyzed {
		t.Fatalf("logs %+v", v.Logs)
	}
	full := time.Since(start)
	for i := range 20 {
		h.srv.analysisTimeout = full * time.Duration(i+1) / 12
		w := h.post("lab", form, nil)
		if w.Code == http.StatusGatewayTimeout {
			continue // not even the pod was read in time
		}
		v := decodeView(t, w)
		if v.Primary == nil || !v.Logs.Analyzed && (len(v.App) != 0 || v.Logs.Outcome != string(investigation.ReadTimeout)) {
			t.Fatalf("logs %+v primary %+v", v.Logs, v.Primary)
		}
	}
	if n := h.srv.localAnalyses.active.Load(); n != 0 {
		t.Fatalf("%d analyses still hold a slot", n)
	}
}

// A result that completed too late is replaced by one that says nothing of
// the log.
func TestLateDiagnosisIsReplaced(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	log.add("ERROR Failed to open ledger /data/ledger.db: permission denied")
	h, pod := gapHarness(t, log)
	inv, err := h.srv.investigateLocalLogs(context.Background(), h.clients["lab"], h.srv.getState("lab").scan.ownershipIndex(),
		localLogRequest{cluster: "lab", namespace: pod.Namespace, pod: pod.Name, podUID: string(pod.UID), workload: "Pod/trace-1",
			container: "trace", containerID: "containerd://trace-1-11", previous: true})
	if err != nil || inv.diagnosis.Reads[0].Outcome != investigation.ReadLines || len(inv.diagnosis.Evidence) != 1 {
		t.Fatalf("err %v diagnosis %+v", err, inv.diagnosis.Reads)
	}
	d, err := inv.withoutLogs()
	if err != nil || !d.Local.Matched || d.Reads[0].Outcome != investigation.ReadTimeout || d.Reads[0].Lines != 0 || d.Evidence != nil {
		t.Fatalf("err %v diagnosis %+v", err, d.Reads)
	}
	for _, o := range d.Case.Evidence {
		if strings.HasPrefix(o.ID, "log") {
			t.Fatalf("observation %s survived", o.ID)
		}
	}
	late, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if !expired(late) || expired(context.Background()) {
		t.Fatal("expired")
	}
}

// Clients that leave free their slots at once, not when the classification
// would have ended.
func TestLeavingFreesTheSlot(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	for i := range 4500 {
		log.add("ERROR Failed to open ledger /data/" + strconv.Itoa(i) + "/ledger.db: permission denied")
	}
	h, pod := gapHarness(t, log)
	form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
	start := time.Now()
	h.post("lab", form, nil)
	full := time.Since(start)
	served := make(chan struct{}, 1)
	h.srv.podLogReader = logServer(log.Bytes, func(*corev1.PodLogOptions) {
		select {
		case served <- struct{}{}:
		default:
		}
	})
	for range 3 {
		ctx, leave := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.post("lab", form, func(r *http.Request) { *r = *r.WithContext(ctx) })
		}()
		<-served
		time.Sleep(full / 16) // while it classifies
		left := time.Now()
		leave()
		<-done
		if held := time.Since(left); held > full/2 {
			t.Fatalf("the slot was held for %v after the client left; an analysis takes %v", held, full)
		}
		if n := h.srv.localAnalyses.active.Load(); n != 0 {
			t.Fatalf("%d slots held", n)
		}
	}
}

// Evidence of both segments is kept with one set of identities, and what an
// earlier segment reported is counted when it is left out.
func TestEvidenceAcrossAGap(t *testing.T) {
	log := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
	log.add("ERROR Failed to connect to orders-db.data.svc:5432: connection refused")
	log.fill(12000, 100)
	log.add("INFO Reconnected to orders-db.data.svc:5432 successfully", "ERROR Failed to open ledger /data/ledger.db: permission denied")
	h, pod := gapHarness(t, log)
	inv, err := h.srv.investigateLocalLogs(context.Background(), h.clients["lab"], h.srv.getState("lab").scan.ownershipIndex(),
		localLogRequest{cluster: "lab", namespace: pod.Namespace, pod: pod.Name, podUID: string(pod.UID), workload: "Pod/trace-1",
			container: "trace", containerID: "containerd://trace-1-11", previous: true})
	if err != nil {
		t.Fatal(err)
	}
	d := inv.diagnosis
	if len(d.Evidence) != 2 || len(d.Evidence[0].Groups) != 1 || len(d.Evidence[1].Successes) == 0 {
		t.Fatalf("evidence %+v", d.Evidence)
	}
	failed, succeeded := d.Evidence[0].Groups[0], d.Evidence[1].Successes[0]
	if failed.Identity != succeeded.Identity || failed.Execution == logsignal.Unknown || failed.Observation != d.Earlier[0].ID {
		t.Fatalf("failed %+v succeeded %+v earlier %s", failed, succeeded, d.Earlier[0].ID)
	}
	if d.Omissions.Earlier != 1 || !d.Omissions.Exact {
		t.Fatalf("omissions %+v", d.Omissions)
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
		{"one oversized record", with(func(c *logCoverage) { c.Complete = true; c.skip(1, 40) }),
			"One log record exceeded 64 KiB and was skipped. Other available records were analyzed."},
		{"oversized records, uncertain join", with(func(c *logCoverage) { c.Tail, c.Gap = tailRead, gapUncertain; c.skip(1200, 40) }),
			"Beginning and recent tail analyzed. How they join could not be established, so records between them may be missing or counted twice. " +
				"1,200 log records exceeded 64 KiB and were skipped. The count may include the same record twice. Other available records were analyzed."},
		{"nothing but an oversized record", with(func(c *logCoverage) { c.Complete = true; c.skip(1, 0) }),
			"One log record exceeded 64 KiB and was skipped. No other record was available to analyze, so the log says nothing about the application's health."},
		{"changed", logCoverage{Identity: identityChanged, Requests: 1}, "The selected run changed during collection. Its logs were discarded."},
		{"failed read", logCoverage{Requests: 1}, ""},
	}
	for _, tc := range cases {
		if got := strings.Join(tc.c.notes(), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A skipped record is neither an incomplete capture nor an unavailable log,
// and the page says which it is.
func TestOversizedRecordCoverage(t *testing.T) {
	const failed = "ERROR Failed to open ledger /data/ledger.db: permission denied"
	const skipped, captured = "One log record exceeded 64 KiB and was skipped.", "Complete available log captured."
	for _, c := range []struct {
		name      string
		size      int // of the dump, and whether other records exist
		others    bool
		want, not []string
		found     bool
	}{
		{"at the limit", logsignal.MaxRecord, true, []string{captured}, []string{"skipped"}, true},
		{"above the limit", logsignal.MaxRecord + 1, true, []string{skipped + " Other available records were analyzed."}, []string{captured, "No other record"}, true},
		{"nothing else", logsignal.MaxRecord + 1, false, []string{skipped + " No other record was available to analyze"}, []string{captured, "Other available records were analyzed"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := &kubeletLog{at: time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Second)}
			l.add("INFO dump " + strings.Repeat("x", c.size-len("INFO dump ")))
			if c.others {
				l.fill(20, 100)
				l.add(failed)
			}
			h, pod := gapHarness(t, l)
			form := analysisForm(pod, "Pod/trace-1", "trace", "previous", "containerd://trace-1-11")
			page := html.UnescapeString(h.post("lab", form, func(r *http.Request) { r.Header.Set("Accept", "text/html") }).Body.String())
			for _, s := range c.want {
				if !strings.Contains(page, s) {
					t.Errorf("the page lacks %q", s)
				}
			}
			for _, s := range c.not {
				if strings.Contains(page, s) {
					t.Errorf("the page says %q", s)
				}
			}
			if strings.Contains(page, "ermission denied") != c.found {
				t.Errorf("the failure of the other records: found %v, want %v", !c.found, c.found)
			}
			answer := h.post("lab", form, nil).Body.String()
			if over := c.size > logsignal.MaxRecord; strings.Contains(answer, `"oversized_records":1`) != over || strings.Contains(answer, `"complete_available_log":true`) == over {
				t.Errorf("coverage in the answer: %.900s", answer)
			}
		})
	}
}
