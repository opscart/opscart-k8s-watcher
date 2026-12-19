package analyzer

import (
	"fmt"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Synthetic storage fixtures shaped like the managed-cluster report behind
// CAP-01. Every name is synthetic. Values containing "SENSITIVE" stand in for
// share names, secret names, volume handles and mount options, so tests can
// prove that none of them reaches retained or rendered evidence.

const (
	storageFixtureSensitive = "SENSITIVE"
	azureFileDriver         = "file.csi.azure.com"
	azureDiskDriver         = "disk.csi.azure.com"
)

type storageFixtureCluster struct {
	infos   []models.NodeInfo
	nodes   []corev1.Node
	pods    []corev1.Pod
	claims  []corev1.PersistentVolumeClaim
	volumes []corev1.PersistentVolume
}

func (c storageFixtureCluster) run() (NodeOptimizationSnapshotSummary, []NodeOptimizationRecommendation) {
	summary := BuildNMinusOneNodeOptimizationScenariosWithSchedulingAndStorageEvidence(
		c.infos,
		c.pods,
		BuildNodeOptimizationSchedulingEvidence(c.infos, c.nodes),
		BuildNodeOptimizationStorageEvidence(c.claims, c.volumes),
	)
	return summary, BuildNodeOptimizationRecommendations(summary, c.pods)
}

func storageFixtureRecommendation(recommendations []NodeOptimizationRecommendation, pool string) NodeOptimizationRecommendation {
	for _, recommendation := range recommendations {
		if recommendation.PoolKey.PoolName == pool {
			return recommendation
		}
	}
	return NodeOptimizationRecommendation{}
}

// storageFixtureNode is a Ready node with complete topology and an explicit
// allocatable Pod count.
func storageFixtureNode(name, pool, vmSize, zone string, cpu, memGB float64, pods int64) (models.NodeInfo, corev1.Node) {
	info := models.NodeInfo{
		Name: name, NodePool: pool, VMSize: vmSize, Region: "region-1",
		OS: "linux", Priority: "Regular", Provider: "azure", Architecture: "amd64",
		CPUCapacity: cpu, MemGBCapacity: memGB,
	}
	node := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
			corev1.LabelHostname:       name,
			corev1.LabelTopologyZone:   zone,
			corev1.LabelTopologyRegion: "region-1",
		}},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{corev1.ResourcePods: *resource.NewQuantity(pods, resource.DecimalSI)},
		},
	}
	return info, node
}

func storageFixturePod(namespace, name, nodeName string, cpuMilli, memBytes int64, claims ...string) corev1.Pod {
	pod := capacityTestPod(namespace, name, nodeName, cpuMilli, memBytes)
	for i, claim := range claims {
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{
			Name:         fmt.Sprintf("data-%d", i),
			VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim}},
		})
	}
	return pod
}

func storageFixtureClaim(namespace, name, volume string, modes ...corev1.PersistentVolumeAccessMode) corev1.PersistentVolumeClaim {
	return corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, UID: types.UID("uid-" + namespace + "-" + name)},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: volume, AccessModes: modes},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
}

func storageFixtureBoundVolume(claim corev1.PersistentVolumeClaim, source corev1.PersistentVolumeSource, modes ...corev1.PersistentVolumeAccessMode) corev1.PersistentVolume {
	return corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: claim.Spec.VolumeName},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: source,
			AccessModes:            modes,
			ClaimRef:               &corev1.ObjectReference{Namespace: claim.Namespace, Name: claim.Name, UID: claim.UID},
			MountOptions:           []string{"dir_mode=0777", "credentials=" + storageFixtureSensitive + "-mount-option"},
		},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeBound},
	}
}

// storageFixtureAzureFile is a legacy in-tree Azure Files volume: RWX on both
// sides, no node affinity, optional StorageClass.
func storageFixtureAzureFile(namespace, claimName, volumeName, storageClass string) (corev1.PersistentVolumeClaim, corev1.PersistentVolume) {
	claim := storageFixtureClaim(namespace, claimName, volumeName, corev1.ReadWriteMany)
	secretNamespace := namespace
	volume := storageFixtureBoundVolume(claim, corev1.PersistentVolumeSource{AzureFile: &corev1.AzureFilePersistentVolumeSource{
		SecretName:      "azure-storage-account-" + storageFixtureSensitive + "-secret",
		ShareName:       storageFixtureSensitive + "-share-" + claimName,
		SecretNamespace: &secretNamespace,
	}}, corev1.ReadWriteMany)
	if storageClass != "" {
		claim.Spec.StorageClassName = &storageClass
		volume.Spec.StorageClassName = storageClass
	}
	return claim, volume
}

// storageFixtureAzureFileCSI is an Azure Files CSI volume.
func storageFixtureAzureFileCSI(namespace, claimName, volumeName string) (corev1.PersistentVolumeClaim, corev1.PersistentVolume) {
	claim := storageFixtureClaim(namespace, claimName, volumeName, corev1.ReadWriteMany)
	volume := storageFixtureBoundVolume(claim, corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
		Driver:             azureFileDriver,
		VolumeHandle:       "rg#" + storageFixtureSensitive + "-account#" + storageFixtureSensitive + "-share#" + volumeName + "#" + namespace,
		VolumeAttributes:   map[string]string{"shareName": storageFixtureSensitive + "-share"},
		NodeStageSecretRef: &corev1.SecretReference{Name: storageFixtureSensitive + "-secret", Namespace: namespace},
	}}, corev1.ReadWriteMany)
	storageClass := "azurefile-csi"
	claim.Spec.StorageClassName = &storageClass
	volume.Spec.StorageClassName = storageClass
	return claim, volume
}

// storageFixtureAzureDisk is an Azure Disk CSI volume pinned to one zone.
func storageFixtureAzureDisk(namespace, claimName, volumeName, zone string) (corev1.PersistentVolumeClaim, corev1.PersistentVolume) {
	claim := storageFixtureClaim(namespace, claimName, volumeName, corev1.ReadWriteOnce)
	volume := storageFixtureBoundVolume(claim, corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
		Driver:       azureDiskDriver,
		VolumeHandle: "/subscriptions/" + storageFixtureSensitive + "/resourceGroups/rg/providers/Microsoft.Compute/disks/" + volumeName,
	}}, corev1.ReadWriteOnce)
	volume.Spec.NodeAffinity = optimizationTestVolumeNodeAffinity("topology.disk.csi.azure.com/zone", corev1.NodeSelectorOpIn, zone)
	storageClass := "managed-csi"
	claim.Spec.StorageClassName = &storageClass
	volume.Spec.StorageClassName = storageClass
	return claim, volume
}

// syntheticAKSStorageCluster reproduces the reported shape: seven Ready
// nodes (two system, five user), about 250 Pods, fourteen Azure Files RWX
// volumes shared by several Pods (twelve with StorageClass azurefile, two
// with none), and one zonal Azure Disk RWO volume used in the system pool.
func syntheticAKSStorageCluster() storageFixtureCluster {
	var c storageFixtureCluster
	var systemNodes, userNodes []string
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("aks-system-%02d", i)
		info, node := storageFixtureNode(name, "system", "Standard_D4s_v5", fmt.Sprintf("region-1-%d", i+1), 4, 16, 110)
		c.infos, c.nodes, systemNodes = append(c.infos, info), append(c.nodes, node), append(systemNodes, name)
	}
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("aks-user-%02d", i)
		info, node := storageFixtureNode(name, "user", "Standard_D8s_v5", fmt.Sprintf("region-1-%d", i%3+1), 8, 32, 110)
		c.infos, c.nodes, userNodes = append(c.infos, info), append(c.nodes, node), append(userNodes, name)
	}
	allNodes := append(append([]string(nil), systemNodes...), userNodes...)

	// Six DaemonSets on every node: 42 Pods of fixed overhead.
	for _, ds := range []string{"kube-proxy", "azure-cns", "csi-azurefile-node", "csi-azuredisk-node", "cloud-node-manager", "ama-logs"} {
		for _, node := range allNodes {
			c.pods = append(c.pods, controllerDaemonSetPod(ds, node, 50))
		}
	}

	// System pool: add-ons plus one monitoring Pod on a zonal Azure Disk.
	for i, name := range []string{"coredns-a", "coredns-b", "metrics-server-a", "metrics-server-b", "konnectivity-a", "konnectivity-b"} {
		c.pods = append(c.pods, storageFixturePod("kube-system", name, systemNodes[i%2], 100, 128<<20))
	}
	diskClaim, diskVolume := storageFixtureAzureDisk("monitoring", "prometheus-data", "pvc-disk-prometheus", "region-1-1")
	c.claims, c.volumes = append(c.claims, diskClaim), append(c.volumes, diskVolume)
	c.pods = append(c.pods, storageFixturePod("monitoring", "prometheus-0", systemNodes[0], 500, 2<<30, "prometheus-data"))

	// User pool: 14 shared Azure Files claims across seven namespaces, each
	// mounted by three Pods, and stateless Pods filling the rest.
	namespaces := []string{"orders", "billing", "catalog", "search", "media", "reports", "portal"}
	podIndex := 0
	for i := 0; i < 14; i++ {
		namespace := namespaces[i%len(namespaces)]
		storageClass := "azurefile"
		if i >= 12 {
			storageClass = ""
		}
		claimName := fmt.Sprintf("shared-%02d", i)
		claim, volume := storageFixtureAzureFile(namespace, claimName, fmt.Sprintf("pvc-files-%02d", i), storageClass)
		c.claims, c.volumes = append(c.claims, claim), append(c.volumes, volume)
		for replica := 0; replica < 3; replica++ {
			c.pods = append(c.pods, storageFixturePod(namespace, fmt.Sprintf("files-%02d-%d", i, replica), userNodes[podIndex%len(userNodes)], 150, 256<<20, claimName))
			podIndex++
		}
	}
	for i := 0; i < 159; i++ {
		namespace := namespaces[i%len(namespaces)]
		c.pods = append(c.pods, storageFixturePod(namespace, fmt.Sprintf("web-%03d", i), userNodes[podIndex%len(userNodes)], 100, 192<<20))
		podIndex++
	}
	return c
}

// storageEligibilityForTest flattens podStorageEligibleNodeNames for tests
// that predate structured constraint issues.
func storageEligibilityForTest(pod corev1.Pod, nodes []NodeOptimizationSchedulingNode, evidence *NodeOptimizationStorageEvidence) ([]string, bool, string) {
	storage, issue := podStorageEligibleNodeNames(pod, nodes, evidence, nil)
	if issue != nil {
		return nil, true, issue.message()
	}
	return storage.eligible, storage.persistent, ""
}

// constraintEvidenceText joins every retained constraint, detail and example
// of a summary's pools, for assertions about which constraint was reported.
func constraintEvidenceText(summary NodeOptimizationSnapshotSummary) string {
	var parts []string
	for _, pool := range summary.PoolEvidence {
		for _, group := range pool.Constraints.Groups {
			parts = append(parts, group.Code, group.Constraint, group.StorageSource, group.AccessMode)
			for _, example := range group.Examples {
				parts = append(parts, example.Pod, example.Claim, example.Volume, example.Detail)
			}
		}
	}
	return strings.Join(parts, " | ")
}

// nodeOptimizationDiagnosticText is every warning and every grouped
// constraint of a summary, for tests that assert which reason was reported.
func nodeOptimizationDiagnosticText(summary NodeOptimizationSnapshotSummary) string {
	return strings.Join(summary.Warnings, " ") + " | " + constraintEvidenceText(summary)
}
