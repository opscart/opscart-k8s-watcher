package main

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestReadinessReviewClusterKeys(t *testing.T) {
	seen := map[string]bool{}
	for _, key := range []string{"", "current-context", ":", "::", "prod"} {
		scan := readinessScan(t, key, []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("one", 40)})
		req := readinessRequestFixture()
		req.cluster = key
		in, _, err := readinessInput(scan.readiness, req)
		if err != nil {
			t.Fatal(err)
		}
		out, err := investigation.Assess(t.Context(), in)
		if err != nil || out.Next == nil || in.Scope.Cluster == "" || seen[in.Scope.Cluster] {
			t.Fatalf("invalid or colliding planner key for %q: %v", key, err)
		}
		seen[in.Scope.Cluster] = true
	}
}

func TestReadinessReviewConflictingSource(t *testing.T) {
	for _, field := range []string{"component", "controller"} {
		ev := appProbe("one", 40)
		ev.ReportingController = "kubelet"
		if field == "component" {
			ev.Source.Component = "custom"
		} else {
			ev.ReportingController = "custom"
		}
		if _, why := parseReadinessEvent(ev); why == eventAccepted {
			t.Errorf("conflicting %s accepted", field)
		}
	}
}

func TestReadinessReviewRepeatedWithoutLast(t *testing.T) {
	ev := appProbe("one", 40)
	ev.Count = 3
	ev.LastTimestamp.Time = time.Time{}
	if at, ok := eventOccurrence(ev); ok || !at.IsZero() {
		t.Fatal("first occurrence used as latest")
	}
}

func reviewPods(n int) []*corev1.Pod {
	pods := make([]*corev1.Pod, n)
	for i := range pods {
		pod := readinessPodFixture()
		pod.Name = fmt.Sprintf("aaa-%06d", i)
		pod.UID = types.UID(pod.Name)
		pods[i] = pod
	}
	return pods
}

func TestReadinessReviewRetention(t *testing.T) {
	pods := append(reviewPods(2000), readinessPodFixture())
	for range 2 {
		p := buildReadinessProjection(rCluster, pods, []*corev1.Event{appProbe("one", 40)}, true, true, rat(45), rat(45))
		in, r, err := readinessInput(p, readinessRequestFixture())
		if err != nil || len(in.Evidence) != 1 || r.podsDropped != len(pods)-readinessMaxPods {
			t.Fatalf("verified probe lost under pressure: %v", err)
		}
		slices.Reverse(pods)
	}
}

func BenchmarkReadinessReview(b *testing.B) {
	for _, n := range []int{512, 2000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			pods := reviewPods(n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p := buildReadinessProjection(rCluster, pods, nil, true, true, rat(45), rat(45))
				if len(p.pods) != readinessMaxPods {
					b.Fatal("wrong size")
				}
			}
		})
	}
}

func TestReadinessReviewUnnamedLogs(t *testing.T) {
	scan := readinessScan(t, "", []*corev1.Pod{readinessPodFixture()}, []*corev1.Event{appProbe("one", 40)})
	f := token401()
	f.cluster = ""
	req := readinessRequestFixture(f)
	req.cluster = ""
	out := assessReadiness(t, scan, req)
	if !readinessHasGap(out, investigation.GapUnknownCluster, "log:token-1") {
		t.Fatal("missing binding inferred")
	}
	req.logs[0].currentContext = true
	out = assessReadiness(t, scan, req)
	if _, ok := readinessObservation(out, investigation.CodeFailuresProximate); !ok {
		t.Fatal("bound log lost")
	}
	if _, err := req.logs[0].evidence("current-context"); err != investigation.ErrForeignCluster {
		t.Fatal("foreign binding")
	}
}

func TestReadinessReviewUnsynced(t *testing.T) {
	for _, kind := range []clusterstate.ResourceKind{clusterstate.ResourcePods, clusterstate.ResourcePodWarningEvents} {
		cs := clusterstate.NewClusterState(rCluster)
		cs.Update(clusterstate.ClusterResources{Pods: []*corev1.Pod{readinessPodFixture()}, PodWarningEvents: []*corev1.Event{appProbe("one", 40)}})
		for _, k := range []clusterstate.ResourceKind{clusterstate.ResourcePods, clusterstate.ResourcePodWarningEvents} {
			cs.SetResourceState(k, clusterstate.ResourceState{Synced: true, ObservedAt: rat(45)})
		}
		cs.SetResourceState(kind, clusterstate.ResourceState{Synced: false, ObservedAt: rat(45)})
		scan := buildClusterScan(&dashboardState{costAnalyzer: analyzer.NewNodePoolCostAnalyzer("")}, cs.Publish())
		_, _, err := readinessInput(scan.readiness, readinessRequestFixture())
		want := errReadinessNoPods
		if kind == clusterstate.ResourcePodWarningEvents {
			want = errReadinessNoEvents
		}
		if err != want {
			t.Fatalf("unsynced %v: got %v", kind, err)
		}
	}
}

func TestReadinessReviewManyProbes(t *testing.T) {
	var events []*corev1.Event
	for i := 0; i < 101; i++ {
		events = append(events, appProbe(fmt.Sprint(i), i))
	}
	for range 2 {
		p := buildReadinessProjection(rCluster, []*corev1.Pod{readinessPodFixture()}, events, true, true, rat(110), rat(110))
		pod := p.pods[rNamespace+"/"+rPod]
		if len(pod.probes) != 16 || pod.excluded.probesDropped != 85 || pod.probes[15].id != "kev:85" {
			t.Fatal("incorrect overflow or order")
		}
		slices.Reverse(events)
	}
}

func TestReadinessReviewRecency(t *testing.T) {
	pods := reviewPods(1100)
	events := make([]*corev1.Event, len(pods))
	for i, pod := range pods {
		ev := appProbe(fmt.Sprint(i), i)
		ev.InvolvedObject.Name, ev.InvolvedObject.UID = pod.Name, pod.UID
		events[i] = ev
	}
	for range 2 {
		p := buildReadinessProjection(rCluster, pods, events, true, true, rat(1200), rat(1200))
		for _, pod := range pods {
			_, ok := p.pods[pod.Namespace+"/"+pod.Name]
			if ok != (pod.Name >= "aaa-000588") {
				t.Fatalf("unexpected cutoff for %s", pod.Name)
			}
		}
		slices.Reverse(pods)
		slices.Reverse(events)
	}
}
