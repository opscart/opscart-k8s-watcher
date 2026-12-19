package analyzer

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// optimizationWorkloadShape is a synthetic Node Optimization workload. The
// shapes match the REL-1A performance audit so results stay comparable.
type optimizationWorkloadShape struct {
	name  string
	pools int
	// podCPU "300m" fits on the first removal attempt; "370m" passes the
	// aggregate check but leaves the last Pod unplaced for every removal.
	podCPU string
	fail   bool
	// antiEvery gives every k-th Pod hostname anti-affinity within its
	// three-Pod group (0 = none).
	antiEvery int
	// residentAnti puts the simulated pool's Pods under required
	// anti-affinity declared only by Pods in a second pool.
	residentAnti bool
	// hostPortEvery gives every k-th Pod one of twenty host ports (0 =
	// none), so relocated Pods contend for ports on the same nodes.
	hostPortEvery int
	// memoryStepKi lowers node i's allocatable memory by (i%5)*step KiB, as
	// real kubelets report slightly different values for one VM shape.
	memoryStepKi int
}

var optimizationWorkloadShapes = []optimizationWorkloadShape{
	{name: "fit-1pool", pools: 1, podCPU: "300m"},
	{name: "fail-1pool", pools: 1, podCPU: "370m", fail: true},
	{name: "fit-10pools", pools: 10, podCPU: "300m"},
	{name: "fail-10pools", pools: 10, podCPU: "370m", fail: true},
	{name: "fit-1pool-anti20pct", pools: 1, podCPU: "300m", antiEvery: 5},
	{name: "fit-resident-anti", pools: 2, podCPU: "300m", residentAnti: true},
	{name: "fit-1pool-hostport10pct", pools: 1, podCPU: "300m", hostPortEvery: 10},
	{name: "fail-1pool-hostport10pct", pools: 1, podCPU: "370m", fail: true, hostPortEvery: 10},
	{name: "fit-1pool-memvary", pools: 1, podCPU: "300m", memoryStepKi: 8},
	{name: "fail-1pool-memvary", pools: 1, podCPU: "370m", fail: true, memoryStepKi: 8},
}

// optimizationWorkload builds nodes of 4 CPU / 8 GiB and pods of 64 MiB.
func optimizationWorkload(shape optimizationWorkloadShape, nodeCount, podCount int) ([]models.NodeInfo, []corev1.Node, []corev1.Pod) {
	perPool := nodeCount / shape.pools
	infos := make([]models.NodeInfo, 0, nodeCount)
	nodes := make([]corev1.Node, 0, nodeCount)
	for pool := 0; pool < shape.pools; pool++ {
		for i := 0; i < perPool; i++ {
			name := fmt.Sprintf("p%02d-n%04d", pool, i)
			info, node := topologySpreadTestNode(name, fmt.Sprintf("pool-%02d", pool), name, fmt.Sprintf("zone-%d", i%3), "region-1")
			if shape.memoryStepKi > 0 {
				lowered := int64(i%5*shape.memoryStepKi) << 10
				info.MemGBCapacity -= float64(lowered) / (1 << 30)
				memory := node.Status.Allocatable[corev1.ResourceMemory]
				memory.Sub(*resource.NewQuantity(lowered, resource.BinarySI))
				node.Status.Allocatable[corev1.ResourceMemory] = memory
			}
			infos = append(infos, info)
			nodes = append(nodes, node)
		}
	}
	if shape.fail {
		// Ten Pods fit per node; ten per retained node plus one cannot.
		podCount = shape.pools * (10*(perPool-1) + 1)
	}
	pods := make([]corev1.Pod, 0, podCount)
	for i := 0; i < podCount; i++ {
		pool := i % shape.pools
		indexInPool := i / shape.pools
		pod := optimizationTestPod("apps", "w"+strconv.Itoa(i), nodes[pool*perPool+indexInPool%perPool].Name, corev1.PodRunning, shape.podCPU, "64Mi")
		group := "g" + strconv.Itoa(indexInPool/3)
		pod.Labels = map[string]string{"app": group}
		if shape.antiEvery > 0 && i%shape.antiEvery == 0 {
			pod.Spec.Affinity = optimizationAntiAffinity(corev1.LabelHostname, group)
		}
		if shape.hostPortEvery > 0 && i%shape.hostPortEvery == 0 {
			port := int32(8000 + (i/shape.hostPortEvery)%20)
			pod.Spec.Containers[0].Ports = []corev1.ContainerPort{{ContainerPort: port, HostPort: port}}
		}
		if shape.residentAnti && pool == 1 {
			pod.Labels = map[string]string{"app": "resident-" + strconv.Itoa(indexInPool)}
			pod.Spec.Affinity = optimizationAntiAffinity(corev1.LabelHostname, group)
		}
		pods = append(pods, pod)
	}
	return infos, nodes, pods
}

func optimizationAntiAffinity(topologyKey, app string) *corev1.Affinity {
	return &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
			TopologyKey:   topologyKey,
			LabelSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": app}},
		}},
	}}
}

// runOptimizationPipeline mirrors the dashboard's buildNodeOptimization
// without savings, which cannot change recommendations.
func runOptimizationPipeline(
	infos []models.NodeInfo,
	nodes []corev1.Node,
	pods []corev1.Pod,
	budget *nodeOptimizationWorkBudget,
) (NodeOptimizationSnapshotSummary, []NodeOptimizationRecommendation) {
	scheduling := BuildNodeOptimizationSchedulingEvidence(infos, nodes)
	storage := BuildNodeOptimizationStorageEvidence(nil, nil)
	summary := buildNMinusOneNodeOptimizationScenarios(infos, pods, &scheduling, &storage, budget)
	return summary, BuildNodeOptimizationRecommendations(summary, pods)
}

func BenchmarkNodeOptimizationPipeline(b *testing.B) {
	sizes := [][2]int{{10, 100}, {50, 500}, {100, 1000}, {250, 2500}, {500, 5000}}
	for _, shape := range optimizationWorkloadShapes {
		for _, size := range sizes {
			b.Run(fmt.Sprintf("%s/nodes=%d/pods=%d", shape.name, size[0], size[1]), func(b *testing.B) {
				if testing.Short() && size[0] > 100 {
					b.Skip("large sizes are skipped in -short mode")
				}
				infos, nodes, pods := optimizationWorkload(shape, size[0], size[1])
				b.ReportAllocs()
				b.ResetTimer()
				var summary NodeOptimizationSnapshotSummary
				for i := 0; i < b.N; i++ {
					summary, _ = runOptimizationPipeline(infos, nodes, pods, newNodeOptimizationWorkBudget(nodeOptimizationDefaultWorkLimit))
				}
				b.StopTimer()
				evaluated := 0
				for _, scenario := range summary.Scenarios {
					evaluated += scenario.Work.CandidatesEvaluated
				}
				b.ReportMetric(float64(summary.SimulationBudget.WorkUsed), "work/op")
				b.ReportMetric(float64(evaluated), "candidates/op")
				b.ReportMetric(float64(summary.SimulationBudget.BudgetExceededPoolCount), "exhausted-pools/op")
			})
		}
	}
}
