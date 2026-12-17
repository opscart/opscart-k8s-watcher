package main

import (
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestReadinessEventParsing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		edit      func(*corev1.Event)
		want      eventExclusion
		container string
		status    int
	}{
		{"http status", func(*corev1.Event) {}, eventAccepted, "app", 503},
		{"no fieldPath stays pod scoped", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "" },
			eventAccepted, "", 503},
		{"digits are not a status", func(e *corev1.Event) {
			e.Message = "Readiness probe failed: dial tcp 10.0.0.5:8080: connect: connection refused 503"
		}, eventAccepted, "app", 0},
		{"reporting controller", func(e *corev1.Event) {
			e.Source.Component, e.ReportingController = "", "kubelet"
		}, eventAccepted, "app", 503},
		{"liveness", func(e *corev1.Event) {
			e.Message = "Liveness probe failed: HTTP probe failed with statuscode: 500"
		}, eventLiveness, "", 0},
		{"startup", func(e *corev1.Event) { e.Message = "Startup probe failed: timeout" },
			eventStartup, "", 0},
		{"errored readiness", func(e *corev1.Event) { e.Message = "Readiness probe errored: rpc error" },
			eventOtherUnhealthy, "", 0},
		{"other reason", func(e *corev1.Event) { e.Reason = "BackOff" }, eventUnrelated, "", 0},
		{"not kubelet", func(e *corev1.Event) { e.Source.Component = "custom-controller" },
			eventUnrelated, "", 0},
		{"normal type", func(e *corev1.Event) { e.Type = corev1.EventTypeNormal }, eventUnrelated, "", 0},
		{"missing pod uid", func(e *corev1.Event) { e.InvolvedObject.UID = "" }, eventUnidentified, "", 0},
		{"not a pod", func(e *corev1.Event) { e.InvolvedObject.Kind = "Node" }, eventUnidentified, "", 0},
		{"namespace conflict", func(e *corev1.Event) { e.InvolvedObject.Namespace = "other" },
			eventUnidentified, "", 0},
		{"unsafe event uid", func(e *corev1.Event) { e.UID = "a b" }, eventUnidentified, "", 0},
		{"open path", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.containers{app" },
			eventMalformedPath, "", 0},
		{"trailing path", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.containers{app}.x" },
			eventMalformedPath, "", 0},
		{"empty name", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.containers{}" },
			eventMalformedPath, "", 0},
		{"invalid name", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.containers{App}" },
			eventMalformedPath, "", 0},
		{"index path", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.containers[0]" },
			eventMalformedPath, "", 0},
		{"init container", func(e *corev1.Event) { e.InvolvedObject.FieldPath = "spec.initContainers{init}" },
			eventNonApplication, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := appProbe("e1", 40)
			tc.edit(ev)
			probe, why := parseReadinessEvent(ev)
			if why != tc.want || probe.container != tc.container || probe.status != tc.status {
				t.Fatalf("got %v %#v", why, probe)
			}
		})
	}
}

func TestReadinessHTTPStatus(t *testing.T) {
	for output, want := range map[string]int{
		" HTTP probe failed with statuscode: 503":       503,
		" HTTP probe failed with statuscode: 401\n":     401,
		" HTTP probe failed with statuscode: 5030":      0,
		" HTTP probe failed with statuscode: 503 extra": 0,
		" HTTP probe failed with statuscode: 099":       0,
		" HTTP probe failed with statuscode: 600":       0,
		" Get http://10.0.0.5:8080/ready: 503":          0,
		"":                                              0,
	} {
		if got := httpStatus(output); got != want {
			t.Errorf("httpStatus(%q) = %d, want %d", output, got, want)
		}
	}
}

// A repeated event is timed at its latest occurrence. Creation time is an API
// write and is never used as an occurrence.
func TestReadinessEventOccurrence(t *testing.T) {
	legacy := appProbe("e1", 40)
	legacy.FirstTimestamp, legacy.Count = metav1.NewTime(rat(10)), 6
	series := kubeletEvent("e2", "spec.containers{app}", rProbe503, time.Time{})
	series.EventTime = metav1.NewMicroTime(rat(5))
	series.Series = &corev1.EventSeries{Count: 4, LastObservedTime: metav1.NewMicroTime(rat(42))}
	eventTimeOnly := kubeletEvent("e3", "spec.containers{app}", rProbe503, time.Time{})
	eventTimeOnly.EventTime = metav1.NewMicroTime(rat(7))
	untimed := kubeletEvent("e4", "spec.containers{app}", rProbe503, time.Time{})
	for ev, want := range map[*corev1.Event]time.Time{legacy: rat(40), series: rat(42),
		eventTimeOnly: rat(7), untimed: {}} {
		if got, _ := eventOccurrence(ev); !got.Equal(want) {
			t.Errorf("%s: occurrence %v, want %v", ev.UID, got, want)
		}
	}
}

func TestReadinessContainerStatus(t *testing.T) {
	pod := readinessPodFixture()
	waiting := corev1.ContainerStatus{Name: "proxy", ContainerID: "containerd://cid-proxy-0",
		RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
			Reason: "CrashLoopBackOff"}},
		LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
			ContainerID: "containerd://cid-proxy-0", StartedAt: metav1.NewTime(rat(1))}}}
	pod.Status.ContainerStatuses[1] = waiting
	containers, _ := readinessContainers(pod)
	proxy := containers[1]
	if !proxy.statusKnown || proxy.running || proxy.containerID != "" || !proxy.startedAt.IsZero() ||
		proxy.restarts != 3 {
		t.Fatalf("waiting container must not borrow its previous run: %#v", proxy)
	}

	pod.Status.ContainerStatuses[1] = corev1.ContainerStatus{Name: "proxy", Ready: false}
	containers, _ = readinessContainers(pod)
	if containers[1].statusKnown {
		t.Fatal("status without a state is not known")
	}
	pod.Status.ContainerStatuses = pod.Status.ContainerStatuses[:1]
	containers, _ = readinessContainers(pod)
	if len(containers) != 2 || containers[1].statusKnown || containers[1].name != "proxy" {
		t.Fatalf("missing status must keep the container listed and unknown: %#v", containers)
	}
	pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses, pod.Status.ContainerStatuses[0])
	containers, _ = readinessContainers(pod)
	if containers[0].statusKnown {
		t.Fatal("duplicate status names are not a known status")
	}
}

// Events join on namespace, name and UID together. An event for a recreated
// pod with the same name, or naming one pod with another's UID, is not joined.
func TestReadinessEventJoin(t *testing.T) {
	staging := readinessPodFixture()
	staging.Namespace, staging.UID = "staging", "uid-staging"
	oldPod := appProbe("old", 20)
	oldPod.InvolvedObject.UID = "uid-pod-0"
	crossed := appProbe("crossed", 41)
	crossed.InvolvedObject.UID = "uid-staging"
	stagingEvent := appProbe("stg", 42)
	stagingEvent.Namespace, stagingEvent.InvolvedObject.Namespace = "staging", "staging"
	stagingEvent.InvolvedObject.UID = "uid-staging"

	scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture(), staging},
		[]*corev1.Event{appProbe("e1", 40), oldPod, crossed, stagingEvent})
	p := scan.readiness
	if p.unjoinedEvents != 2 {
		t.Fatalf("unjoined = %d, want 2", p.unjoinedEvents)
	}
	if got := p.pods[rNamespace+"/"+rPod].probes; len(got) != 1 || got[0].id != "kev:e1" {
		t.Fatalf("shop pod probes = %#v", got)
	}
	if got := p.pods["staging/"+rPod].probes; len(got) != 1 || got[0].id != "kev:stg" {
		t.Fatalf("staging pod probes = %#v", got)
	}
}

func TestReadinessProjectionBounds(t *testing.T) {
	t.Run("pods", func(t *testing.T) {
		var pods []*corev1.Pod
		for i := 0; i <= readinessMaxPods; i++ {
			pod := readinessPodFixture()
			pod.Name, pod.UID = fmt.Sprintf("web-%04d", i), types.UID(fmt.Sprintf("uid-%04d", i))
			pods = append(pods, pod)
		}
		p := buildReadinessProjection(rCluster, pods, []*corev1.Event{}, true, true, rat(45), rat(45))
		if len(p.pods) != readinessMaxPods || p.podsDropped != 1 {
			t.Fatalf("retained %d, dropped %d", len(p.pods), p.podsDropped)
		}
		req := readinessRequestFixture()
		req.pod = fmt.Sprintf("web-%04d", readinessMaxPods)
		req.fingerprint = "shop/Workload/" + req.pod + "/probe_failure"
		if _, report, err := readinessInput(p, req); err != errReadinessTruncated || report.podsDropped != 1 {
			t.Fatalf("dropped pod: %v %#v", err, report)
		}
		req.pod = "web-0000"
		req.fingerprint = "shop/Workload/web-0000/probe_failure"
		if _, _, err := readinessInput(p, req); err != nil {
			t.Fatalf("retained pod: %v", err)
		}
	})
	t.Run("containers", func(t *testing.T) {
		pod := readinessPodFixture()
		for i := len(pod.Spec.Containers); i <= readinessMaxContainers; i++ {
			name := "side-" + strconv.Itoa(i)
			pod.Spec.Containers = append(pod.Spec.Containers, corev1.Container{Name: name})
			pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses,
				runningStatus(name, "containerd://"+name, rt0, true, 0))
		}
		scan := readinessScan(t, rCluster, []*corev1.Pod{pod}, []*corev1.Event{appProbe("e1", 40)})
		if _, _, err := readinessInput(scan.readiness, readinessRequestFixture()); err != errReadinessStatusUnknown {
			t.Fatalf("truncated container list must refuse, got %v", err)
		}
	})
	t.Run("probes", func(t *testing.T) {
		var events []*corev1.Event
		for i := 0; i < readinessMaxProbes+4; i++ {
			events = append(events, appProbe(fmt.Sprintf("e%02d", i), 20+i))
		}
		scan := readinessScan(t, rCluster, []*corev1.Pod{readinessPodFixture()}, events)
		in, report, err := readinessInput(scan.readiness, readinessRequestFixture())
		if err != nil || report.excluded.probesDropped != 4 || len(in.Evidence) != readinessMaxProbes {
			t.Fatalf("err %v, dropped %d, kept %d", err, report.excluded.probesDropped, len(in.Evidence))
		}
		if in.Evidence[0].ID != fmt.Sprintf("kev:e%02d", readinessMaxProbes+3) {
			t.Fatalf("newest probe not kept first: %s", in.Evidence[0].ID)
		}
	})
}

// Mutating source objects after the pass changes nothing the adapter returns,
// and no raw message, env, argument, annotation or image value survives.
func TestReadinessProjectionIsolation(t *testing.T) {
	pod := readinessPodFixture()
	probe := appProbe("e1", 40)
	liveness := kubeletEvent("e2", "spec.containers{app}",
		"Liveness probe failed: Get http://"+rSentinel+"/healthz", rat(41))
	rawReady := kubeletEvent("e3", "spec.containers{app}",
		"Readiness probe failed: dial tcp "+rSentinel+":8080 503", rat(39))
	scan := readinessScan(t, rCluster, []*corev1.Pod{pod}, []*corev1.Event{probe, liveness, rawReady})
	req := readinessRequestFixture(token401())
	before, report, err := readinessInput(scan.readiness, req)
	if err != nil {
		t.Fatal(err)
	}
	out := assessReadiness(t, scan, req)

	pod.UID = "uid-other"
	pod.Status.ContainerStatuses[0].Ready = true
	pod.Status.ContainerStatuses[0].ContainerID = "containerd://cid-mutated"
	probe.InvolvedObject.FieldPath, probe.Message = "", "Readiness probe failed: mutated"
	probe.LastTimestamp = metav1.NewTime(rat(59))
	after, _, err := readinessInput(scan.readiness, req)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("source mutation altered the projection: %v", err)
	}
	if !reflect.DeepEqual(out, assessReadiness(t, scan, req)) {
		t.Fatal("source mutation altered the assessment")
	}

	for name, v := range map[string]any{"projection": *scan.readiness, "input": before,
		"report": report, "assessment": out} {
		if s := fmt.Sprintf("%#v", v); strings.Contains(s, rSentinel) {
			t.Errorf("%s retains a raw value: %s", name, s)
		}
	}
	for name, v := range map[string]any{"projection": *scan.readiness, "report": report} {
		if b, err := json.Marshal(v); err != nil || string(b) != "{}" {
			t.Errorf("%s must not serialize run identifiers: %s %v", name, b, err)
		}
	}
}

// The projection and adapter are pure: they cannot reach a cluster, the
// network, a provider, a process or a logger, so they make no client request.
func TestReadinessAdapterImports(t *testing.T) {
	forbidden := []string{"k8s.io/client-go", "net", "os", "log", "aianalysis", "database/sql"}
	for _, name := range []string{
		"investigation_readiness_projection.go", "investigation_readiness_input.go",
		"investigation_readiness_retention.go",
	} {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbidden {
				if path == bad || strings.HasPrefix(path, bad+"/") || strings.HasSuffix(path, "/"+bad) {
					t.Errorf("%s imports %s", name, path)
				}
			}
		}
	}
}
