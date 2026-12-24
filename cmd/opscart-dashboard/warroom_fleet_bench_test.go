package main

import (
	"fmt"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/analyzer"
)

func benchmarkFleetWarRoom(clusters, perCluster int) *server {
	srv := &server{clusterList: make([]string, 0, clusters), states: make(map[string]*dashboardState, clusters)}
	for i := 0; i < clusters; i++ {
		cluster := fmt.Sprintf("cluster-%02d", i)
		srv.clusterList = append(srv.clusterList, cluster)
		pods := make([]analyzer.StalePod, perCluster)
		for j := range pods {
			pods[j] = analyzer.StalePod{Name: fmt.Sprintf("workload-%05d", j), Namespace: "payments", Kind: analyzer.StalePodZombie, Status: "CrashLoopBackOff", Severity: "critical", RestartCount: int32(j % 10)}
		}
		srv.states[cluster] = &dashboardState{ctx: cluster, scan: &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: pods}}, observation: scanObservation{CompletedAt: time.Now()}}
	}
	return srv
}

func BenchmarkWarRoomFleet(b *testing.B) {
	for _, scenario := range []struct{ clusters, issues int }{{1, 100}, {8, 100}, {20, 250}, {50, 500}} {
		b.Run(fmt.Sprintf("%d-clusters-%d-issues", scenario.clusters, scenario.issues), func(b *testing.B) {
			srv := benchmarkFleetWarRoom(scenario.clusters, scenario.issues)
			path := "/warroom?scope=all"
			if scenario.clusters == 1 {
				path = "/warroom?cluster=cluster-00"
			}
			request := httptest.NewRequest("GET", path, nil)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				response := httptest.NewRecorder()
				srv.handleWarRoomPage(response, request)
				if response.Code != 200 {
					b.Fatalf("status %d", response.Code)
				}
				b.SetBytes(int64(response.Body.Len()))
			}
		})
	}
}

func BenchmarkWarRoomCollection(b *testing.B) {
	srv := benchmarkFleetWarRoom(50, 500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, cluster := range srv.clusterList {
			collectWarRoomIssues(srv.states[cluster].scan, 0)
		}
	}
}

func BenchmarkWarRoomFleetConcurrentPublication(b *testing.B) {
	srv := benchmarkFleetWarRoom(8, 100)
	state := srv.states["cluster-00"]
	first := state.scan
	second := &clusterScan{wasteAudit: &analyzer.WasteAudit{StalePods: append([]analyzer.StalePod(nil), first.wasteAudit.StalePods...)}}
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			state.mu.Lock()
			if state.scan == first {
				state.scan = second
			} else {
				state.scan = first
			}
			state.mu.Unlock()
		}
	}()
	request := httptest.NewRequest("GET", "/warroom?scope=all", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		response := httptest.NewRecorder()
		srv.handleWarRoomPage(response, request)
		if response.Code != 200 {
			b.Fatalf("status %d", response.Code)
		}
	}
	b.StopTimer()
	stop.Store(true)
	wg.Wait()
}

func BenchmarkWarRoomFleetParallelReads(b *testing.B) {
	srv := benchmarkFleetWarRoom(8, 100)
	request := httptest.NewRequest("GET", "/warroom?scope=all", nil)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			response := httptest.NewRecorder()
			srv.handleWarRoomPage(response, request)
			if response.Code != 200 {
				b.Fatalf("status %d", response.Code)
			}
		}
	})
}
