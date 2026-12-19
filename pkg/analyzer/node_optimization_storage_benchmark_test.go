package analyzer

import (
	"encoding/json"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// storageWorkload builds ten pools of 8 CPU / 32 GiB nodes. A quarter of the
// Pods mount a shared RWX claim, four Pods per claim; source chooses the
// volume type. "azurefile" is the CAP-01 shape; "unknown-csi" stays
// unsupported and measures grouped evidence collection at scale.
func storageWorkload(source string, nodeCount, podCount int) storageFixtureCluster {
	const pools = 10
	var c storageFixtureCluster
	perPool := nodeCount / pools
	for pool := 0; pool < pools; pool++ {
		for i := 0; i < perPool; i++ {
			info, node := storageFixtureNode(fmt.Sprintf("p%02d-n%04d", pool, i), fmt.Sprintf("pool-%02d", pool), "Standard_D8s_v5", fmt.Sprintf("region-1-%d", i%3+1), 8, 32, 110)
			c.infos, c.nodes = append(c.infos, info), append(c.nodes, node)
		}
	}
	for i := 0; i < podCount; i++ {
		pool := i % pools
		indexInPool := i / pools
		node := c.nodes[pool*perPool+indexInPool%perPool].Name
		namespace := fmt.Sprintf("ns-%02d", indexInPool%20)
		if indexInPool%4 != 0 {
			c.pods = append(c.pods, storageFixturePod(namespace, fmt.Sprintf("w%05d", i), node, 300, 512<<20))
			continue
		}
		claimIndex := indexInPool / 16
		claimName := fmt.Sprintf("shared-p%02d-%04d", pool, claimIndex)
		if indexInPool%16 == 0 {
			// The first Pod of each group of four defines the claim.
			volumeName := "pv-" + claimName
			var claim corev1.PersistentVolumeClaim
			var volume corev1.PersistentVolume
			switch source {
			case "azurefile":
				claim, volume = storageFixtureAzureFile(namespace, claimName, volumeName, "azurefile")
			default:
				claim, volume = storageFixtureAzureFileCSI(namespace, claimName, volumeName)
				volume.Spec.CSI.Driver = "storage.example.test"
			}
			c.claims, c.volumes = append(c.claims, claim), append(c.volumes, volume)
		}
		// Claims are namespaced: every Pod of a group uses the claim's namespace.
		claimNamespace := fmt.Sprintf("ns-%02d", (claimIndex*16)%20)
		c.pods = append(c.pods, storageFixturePod(claimNamespace, fmt.Sprintf("w%05d", i), node, 300, 512<<20, claimName))
	}
	return c
}

func BenchmarkNodeOptimizationStorageWorkloads(b *testing.B) {
	sizes := [][2]int{{100, 1000}, {250, 2500}, {500, 5000}}
	for _, source := range []string{"azurefile", "unknown-csi"} {
		for _, size := range sizes {
			b.Run(fmt.Sprintf("%s/nodes=%d/pods=%d", source, size[0], size[1]), func(b *testing.B) {
				if testing.Short() && size[0] > 100 {
					b.Skip("large sizes are skipped in -short mode")
				}
				c := storageWorkload(source, size[0], size[1])
				b.ReportAllocs()
				b.ResetTimer()
				var recommendations []NodeOptimizationRecommendation
				for i := 0; i < b.N; i++ {
					_, recommendations = c.run()
				}
				b.StopTimer()
				raw, _ := json.Marshal(recommendations)
				feasible := 0
				for _, recommendation := range recommendations {
					if recommendation.Classification == NodeOptimizationClassificationFeasible {
						feasible++
					}
				}
				b.ReportMetric(float64(len(raw)), "retained-json-bytes")
				b.ReportMetric(float64(feasible), "feasible-pools")
			})
		}
	}
}
