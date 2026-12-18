package main

import (
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Worked example: a real scan projection of a 503 readiness failure and a
// same-run 401 five seconds earlier. The planner reports both, correlates
// them by time only, and proposes the identity provider check. AI is not
// configured or consulted anywhere on this path.
func TestReadinessProbeTokenPair(t *testing.T) {
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()},
		[]*corev1.Event{appProbe("e1", 40)})
	out := assessReadiness(t, scan, readinessRequestFixture(token401()))

	if out.Stop != investigation.StopProposed || out.Next.Check != investigation.CheckIdentityProvider {
		t.Fatalf("stop %s next %#v", out.Stop, out.Next)
	}
	target := out.Next.Target
	if target.Cluster != rCluster || target.Namespace != rNamespace || target.PodUID != rUID ||
		target.Container != "app" || target.Workload != rFingerprint ||
		target.Run.ContainerID != "containerd://cid-app-1" || !target.Episode.FirstSeen.Equal(rat(40)) {
		t.Fatalf("target %#v", target)
	}
	probe, _ := readinessObservation(out, investigation.CodeProbeFailed)
	if probe.Status != 503 || !probe.EvidenceAt.Equal(rat(40)) || !probe.CollectedAt.Equal(rat(45)) {
		t.Fatalf("probe %#v", probe)
	}
	token, _ := readinessObservation(out, investigation.CodeTokenRejected)
	if token.Strength != investigation.StrengthReported || !token.EvidenceAt.Equal(rat(35)) ||
		!token.CollectedAt.Equal(rat(50)) {
		t.Fatalf("token %#v", token)
	}
	near, ok := readinessObservation(out, investigation.CodeFailuresProximate)
	if !ok || near.Interval != 5*time.Second || near.Strength != investigation.StrengthCorrelated ||
		!readinessHasGap(out, investigation.GapCauseUnverified, "") {
		t.Fatalf("proximity %#v gaps %#v", near, out.Gaps)
	}
	if _, ok := readinessObservation(out, investigation.CodeExpiryReported); ok {
		t.Fatal("a 401 alone must not report expiry")
	}
}

func TestReadinessProposesCurrentLogRead(t *testing.T) {
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()},
		[]*corev1.Event{appProbe("e1", 40)})
	out := assessReadiness(t, scan, readinessRequestFixture())
	if out.Next == nil || out.Next.Check != investigation.CheckCurrentLog ||
		out.Next.Target.Container != "app" {
		t.Fatalf("stop %s next %#v", out.Stop, out.Next)
	}
	if _, ok := readinessObservation(out, investigation.CodeRunningUnready); !ok {
		t.Fatal("running unready app not observed")
	}

	req := readinessRequestFixture()
	req.logsEnabled = false
	if out := assessReadiness(t, scan, req); out.Next == nil ||
		out.Next.Check != investigation.CheckReadinessDep {
		t.Fatalf("logs disabled must not propose a read: %#v", out.Next)
	}
}

// A 401 without a confirmed run ID is reported but never correlated, and a
// finding from a previous run or episode cannot support the current one.
func TestReadinessLogFindingBinding(t *testing.T) {
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()},
		[]*corev1.Event{appProbe("e1", 40)})
	for _, tc := range []struct {
		name string
		edit func(*readinessRequest, *logFinding)
		gap  investigation.GapCode
	}{
		{"time only", func(_ *readinessRequest, f *logFinding) { f.containerID = "" },
			investigation.GapRunUnconfirmed},
		{"previous run", func(_ *readinessRequest, f *logFinding) {
			f.containerID = "containerd://cid-app-0"
		}, investigation.GapPreviousRun},
		{"prior episode", func(r *readinessRequest, f *logFinding) {
			r.episode = investigation.Episode{FirstSeen: rat(40), Reopens: 1}
			f.episode = investigation.Episode{FirstSeen: rat(40)}
		}, investigation.GapPriorEpisode},
		{"unknown current episode", func(r *readinessRequest, f *logFinding) {
			r.episode = investigation.Episode{}
			f.episode = investigation.Episode{FirstSeen: rat(40)}
		}, investigation.GapHistoryMissing},
		{"no line time", func(_ *readinessRequest, f *logFinding) { f.lineAt = time.Time{} },
			investigation.GapUnknownTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := token401()
			req := readinessRequestFixture()
			tc.edit(&req, &f)
			req.logs = []logFinding{f}
			out := assessReadiness(t, scan, req)
			if !readinessHasGap(out, tc.gap, "log:token-1") {
				t.Fatalf("missing %s: %#v", tc.gap, out.Gaps)
			}
			if _, ok := readinessObservation(out, investigation.CodeFailuresProximate); ok {
				t.Fatal("unconfirmed finding was correlated")
			}
		})
	}
}

func TestReadinessIdentityRefusals(t *testing.T) {
	noUID := readinessPodFixture()
	noUID.UID = ""
	pods := []*corev1.Pod{readinessPodFixture()}
	events := []*corev1.Event{appProbe("e1", 40)}
	for _, tc := range []struct {
		name string
		scan *clusterScan
		edit func(*readinessRequest)
		want error
	}{
		{"foreign cluster", readinessScan(t, "cluster-b", pods, events), nil,
			investigation.ErrForeignCluster},
		{"foreign log finding", readinessScan(t, rCluster, pods, events), func(r *readinessRequest) {
			f := token401()
			f.cluster = "cluster-b"
			r.logs = []logFinding{f}
		}, investigation.ErrForeignCluster},
		{"other namespace", readinessScan(t, rCluster, pods, events),
			func(r *readinessRequest) { r.namespace = "staging" }, errReadinessIdentity},
		{"wrong workload", readinessScan(t, rCluster, pods, events),
			func(r *readinessRequest) { r.fingerprint = "shop/Workload/payments/probe_failure" },
			errReadinessIdentity},
		{"other issue type", readinessScan(t, rCluster, pods, events),
			func(r *readinessRequest) { r.fingerprint = "shop/Workload/checkout/crash_loop" },
			errReadinessIdentity},
		{"replaced pod uid", readinessScan(t, rCluster, pods, events),
			func(r *readinessRequest) { r.podUID = "uid-pod-0" }, errReadinessIdentity},
		{"missing pod uid", readinessScan(t, rCluster, []*corev1.Pod{noUID}, events), nil,
			errReadinessIdentity},
		{"pod absent", readinessScan(t, rCluster, []*corev1.Pod{}, events), nil,
			errReadinessNotRetained},
		{"pods unavailable", readinessScan(t, rCluster, nil, events), nil, errReadinessNoPods},
		{"events unavailable", readinessScan(t, rCluster, pods, nil), nil, errReadinessNoEvents},
		{"no scan projection", &clusterScan{}, nil, errReadinessNoPods},
		{"unsupported finding", readinessScan(t, rCluster, pods, events), func(r *readinessRequest) {
			f := token401()
			f.kind = investigation.KindReadinessProbe
			r.logs = []logFinding{f}
		}, errReadinessInvalidFinding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := readinessRequestFixture()
			if tc.edit != nil {
				tc.edit(&req)
			}
			if _, _, err := readinessInput(tc.scan.readiness, req); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// A legacy issue-type alias binds to the canonical workload.
	scan := readinessScan(t, rCluster, pods, events)
	req := readinessRequestFixture()
	req.fingerprint, req.podUID = "shop/Workload/checkout/ProbeFailure", rUID
	if in, _, err := readinessInput(scan.readiness, req); err != nil || in.Scope.Workload != rFingerprint {
		t.Fatalf("alias: %v %q", err, in.Scope.Workload)
	}
}

// The same namespace and pod name in two clusters, and the same pod name in
// two namespaces, never share evidence.
func TestReadinessSameNamesIsolated(t *testing.T) {
	staging := readinessPodFixture()
	staging.Namespace, staging.UID = "staging", "uid-staging"
	stagingEvent := appProbe("stg", 44)
	stagingEvent.Namespace, stagingEvent.InvolvedObject.Namespace = "staging", "staging"
	stagingEvent.InvolvedObject.UID = "uid-staging"
	a := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture(), staging},
		[]*corev1.Event{appProbe("e1", 40), stagingEvent})
	otherPod := readinessPodFixture()
	otherPod.UID = "uid-b"
	otherEvent := appProbe("b1", 43)
	otherEvent.InvolvedObject.UID = "uid-b"
	b := readinessScan(t, "cluster-b", []*corev1.Pod{otherPod}, []*corev1.Event{otherEvent})

	in, _, err := readinessInput(a.readiness, readinessRequestFixture())
	if err != nil || len(in.Evidence) != 1 || in.Evidence[0].ID != "kev:e1" || in.Pod.UID != rUID {
		t.Fatalf("cluster-a shop: %v %#v", err, in.Evidence)
	}
	reqB := readinessRequestFixture()
	reqB.cluster = "cluster-b"
	in, _, err = readinessInput(b.readiness, reqB)
	if err != nil || len(in.Evidence) != 1 || in.Evidence[0].ID != "kev:b1" || in.Pod.UID != "uid-b" {
		t.Fatalf("cluster-b shop: %v %#v", err, in.Evidence)
	}
	if _, _, err := readinessInput(b.readiness, readinessRequestFixture()); err != investigation.ErrForeignCluster {
		t.Fatalf("cluster-a incident on cluster-b scan: %v", err)
	}
}

// A recreated pod with the same name does not inherit its predecessor's
// probe events.
func TestReadinessRecreatedPod(t *testing.T) {
	old := appProbe("old", 40)
	old.InvolvedObject.UID = "uid-pod-0"
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{old})
	in, report, err := readinessInput(scan.readiness, readinessRequestFixture())
	if err != nil || len(in.Evidence) != 0 || report.unjoinedEvents != 1 {
		t.Fatalf("%v %#v %#v", err, in.Evidence, report)
	}
	out := assessReadiness(t, scan, readinessRequestFixture())
	if out.Stop != investigation.StopNoSupport || !readinessHasGap(out, investigation.GapNoProbe, "") {
		t.Fatalf("stop %s gaps %#v", out.Stop, out.Gaps)
	}
}

// Missing status refuses the pod: the planner's Container cannot say
// "unknown", and neither ready nor unready may be guessed.
func TestReadinessMissingStatus(t *testing.T) {
	pod := readinessPodFixture()
	pod.Status.ContainerStatuses = pod.Status.ContainerStatuses[:1]
	scan := readinessScan(t, rCluster, []*corev1.Pod{pod},
		[]*corev1.Event{kubeletEvent("e1", "", rProbe503, rat(40))})
	if got := scan.readiness.pods[rNamespace+"/"+rPod].containers; len(got) != 2 {
		t.Fatalf("containers must stay visible: %#v", got)
	}
	if _, _, err := readinessInput(scan.readiness, readinessRequestFixture()); err != errReadinessStatusUnknown {
		t.Fatalf("got %v", err)
	}
}

func TestReadinessAttribution(t *testing.T) {
	bothUnready := readinessPodFixture()
	bothUnready.Status.ContainerStatuses[1].Ready = false
	single := readinessPodFixture()
	single.Spec.Containers = single.Spec.Containers[:1]
	single.Status.ContainerStatuses = single.Status.ContainerStatuses[:1]
	restarted := readinessPodFixture()
	restarted.Status.ContainerStatuses[0] = runningStatus("app", "containerd://cid-app-2", rat(30), false, 1)
	podScoped := kubeletEvent("e1", "", rProbe503, rat(40))

	t.Run("sidecar ambiguity", func(t *testing.T) {
		scan := readinessScan(t, rCluster, []*corev1.Pod{bothUnready}, []*corev1.Event{podScoped})
		out := assessReadiness(t, scan, readinessRequestFixture())
		probe, _ := readinessObservation(out, investigation.CodeProbeFailed)
		if out.Stop != investigation.StopAmbiguous || probe.Target.Container != "" ||
			!readinessHasGap(out, investigation.GapUnattributed, "kev:e1") {
			t.Fatalf("stop %s probe %#v", out.Stop, probe)
		}
	})
	t.Run("single container without path", func(t *testing.T) {
		scan := readinessScan(t, rCluster, []*corev1.Pod{single}, []*corev1.Event{podScoped})
		out := assessReadiness(t, scan, readinessRequestFixture())
		if probe, _ := readinessObservation(out, investigation.CodeProbeFailed); probe.Target.Container != "app" {
			t.Fatalf("probe %#v", probe)
		}
	})
	t.Run("older probe before candidate run", func(t *testing.T) {
		older := kubeletEvent("e1", "", rProbe503, rat(20))
		scan := readinessScan(t, rCluster, []*corev1.Pod{restarted}, []*corev1.Event{older})
		out := assessReadiness(t, scan, readinessRequestFixture())
		if out.Stop != investigation.StopAmbiguous || out.Next != nil ||
			!readinessHasGap(out, investigation.GapBeforeCandidate, "kev:e1") {
			t.Fatalf("stop %s gaps %#v", out.Stop, out.Gaps)
		}
	})
	t.Run("attributed probe from previous run", func(t *testing.T) {
		scan := readinessScan(t, rCluster, []*corev1.Pod{restarted}, []*corev1.Event{appProbe("e1", 20)})
		out := assessReadiness(t, scan, readinessRequestFixture())
		if out.Stop != investigation.StopNoSupport ||
			!readinessHasGap(out, investigation.GapPreviousRun, "kev:e1") {
			t.Fatalf("stop %s gaps %#v", out.Stop, out.Gaps)
		}
	})
	t.Run("event carries no run id", func(t *testing.T) {
		scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()},
			[]*corev1.Event{appProbe("e1", 40)})
		in, _, _ := readinessInput(scan.readiness, readinessRequestFixture())
		if in.Evidence[0].ContainerID != "" || in.Evidence[0].Episode.Known() {
			t.Fatalf("probe evidence borrowed status or episode: %#v", in.Evidence[0])
		}
	})
}

// Malformed, non-application and non-readiness events never become support,
// and each is counted for the focus pod.
func TestReadinessExcludedEvents(t *testing.T) {
	init := kubeletEvent("e5", "spec.initContainers{init}", rProbe503, rat(40))
	backoff := kubeletEvent("e6", "spec.containers{app}", "Back-off restarting", rat(40))
	backoff.Reason = "BackOff"
	events := []*corev1.Event{
		kubeletEvent("e1", "spec.containers{app", rProbe503, rat(40)),
		kubeletEvent("e2", "spec.containers{app}",
			"Liveness probe failed: HTTP probe failed with statuscode: 500", rat(40)),
		kubeletEvent("e3", "spec.containers{app}", "Startup probe failed: timeout", rat(40)),
		kubeletEvent("e4", "spec.containers{app}", "Readiness probe errored: rpc error", rat(40)),
		init, backoff,
	}
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, events)
	in, report, err := readinessInput(scan.readiness, readinessRequestFixture())
	want := readinessExclusions{liveness: 1, startup: 1, otherUnhealthy: 1, malformedPath: 1,
		nonApplication: 1}
	if err != nil || len(in.Evidence) != 0 || report.excluded != want {
		t.Fatalf("%v %#v %#v", err, in.Evidence, report.excluded)
	}
	if out := assessReadiness(t, scan, readinessRequestFixture()); out.Stop != investigation.StopNoSupport {
		t.Fatalf("stop %s", out.Stop)
	}
}

// A repeated event binds at its latest occurrence; the newest of several
// events is the one the planner reports.
func TestReadinessRepeatedEvents(t *testing.T) {
	restarted := readinessPodFixture()
	restarted.Status.ContainerStatuses[0] = runningStatus("app", "containerd://cid-app-2", rat(30), false, 1)
	repeated := appProbe("e1", 40)
	repeated.FirstTimestamp, repeated.Count = metav1.NewTime(rat(10)), 6
	newer := kubeletEvent("e2", "spec.containers{app}",
		"Readiness probe failed: HTTP probe failed with statuscode: 500", time.Time{})
	newer.EventTime = metav1.NewMicroTime(rat(31))
	newer.Series = &corev1.EventSeries{Count: 3, LastObservedTime: metav1.NewMicroTime(rat(44))}
	scan := readinessScan(t, rCluster, []*corev1.Pod{restarted}, []*corev1.Event{repeated, newer})
	out := assessReadiness(t, scan, readinessRequestFixture())
	probe, _ := readinessObservation(out, investigation.CodeProbeFailed)
	if probe.Status != 500 || !probe.EvidenceAt.Equal(rat(44)) || probe.Target.Container != "app" {
		t.Fatalf("probe %#v", probe)
	}
	if readinessHasGap(out, investigation.GapPreviousRun, "") {
		t.Fatalf("repeat that recurred in the current run was excluded: %#v", out.Gaps)
	}
}

// The War Room summary keeps two warnings by name; the projection keeps the
// readiness failure regardless.
func TestReadinessSurvivesTruncatedSummary(t *testing.T) {
	events := []*corev1.Event{appProbe("e1", 40)}
	for i, at := range []int{41, 42, 43} {
		ev := kubeletEvent("bo"+string(rune('a'+i)), "spec.containers{app}", "Back-off", rat(at))
		ev.Reason = "BackOff"
		events = append(events, ev)
	}
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, events)
	summary := scan.aiPodEvidence.pods[rNamespace+"/"+rPod]
	for _, w := range summary.warningEvents {
		if w.reason == "Unhealthy" {
			t.Fatal("fixture must push the readiness event out of the summary")
		}
	}
	out := assessReadiness(t, scan, readinessRequestFixture())
	if _, ok := readinessObservation(out, investigation.CodeProbeFailed); !ok {
		t.Fatal("readiness failure lost with the summary")
	}
}

func TestReadinessStaleAndUntimed(t *testing.T) {
	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()},
		[]*corev1.Event{appProbe("e1", 40)})
	req := readinessRequestFixture(token401())
	req.stale = true
	out := assessReadiness(t, scan, req)
	if out.Stop != investigation.StopStale || out.Next != nil ||
		!readinessHasGap(out, investigation.GapStale, readinessPodID) {
		t.Fatalf("stale: stop %s", out.Stop)
	}

	// No occurrence time and no acquisition time: nothing is filled in, and
	// the event cannot bind to a run.
	untimed := readinessBuildUnobserved(kubeletEvent("e1", "spec.containers{app}", rProbe503, time.Time{}))
	in, _, err := readinessInput(untimed, readinessRequestFixture())
	if err != nil || !in.Pod.CollectedAt.IsZero() || !in.Evidence[0].At.IsZero() ||
		!in.Evidence[0].CollectedAt.IsZero() {
		t.Fatalf("times were fabricated: %v %#v", err, in)
	}
	out = assessReadinessInput(t, in)
	if out.Stop != investigation.StopNoSupport || !readinessHasGap(out, investigation.GapUnknownRun, "kev:e1") {
		t.Fatalf("untimed: stop %s gaps %#v", out.Stop, out.Gaps)
	}
}

// readinessBuildUnobserved builds a projection whose acquisition recorded no
// observation times.
func readinessBuildUnobserved(events ...*corev1.Event) *readinessProjection {
	return buildReadinessProjection(rCluster, []*corev1.Pod{readinessPodFixture()}, events,
		true, true, time.Time{}, time.Time{})
}

func assessReadinessInput(t *testing.T, in investigation.Input) investigation.Assessment {
	t.Helper()
	out, err := investigation.Assess(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
