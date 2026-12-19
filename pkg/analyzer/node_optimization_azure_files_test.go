package analyzer

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/models"
	corev1 "k8s.io/api/core/v1"
)

// azureFilesTestPool is three Ready user nodes in three zones.
func azureFilesTestPool() storageFixtureCluster {
	var c storageFixtureCluster
	for i, zone := range []string{"region-1-1", "region-1-2", "region-1-3"} {
		info, node := storageFixtureNode("user-"+string(rune('a'+i)), "user", "Standard_D8s_v5", zone, 8, 32, 110)
		c.infos, c.nodes = append(c.infos, info), append(c.nodes, node)
	}
	return c
}

func (c *storageFixtureCluster) addStorage(claim corev1.PersistentVolumeClaim, volume corev1.PersistentVolume) {
	c.claims, c.volumes = append(c.claims, claim), append(c.volumes, volume)
}

func onlyGroup(t *testing.T, recommendation NodeOptimizationRecommendation) NodeOptimizationConstraintGroup {
	t.Helper()
	if len(recommendation.Constraints.Groups) != 1 {
		t.Fatalf("constraint groups = %#v, want exactly one", recommendation.Constraints.Groups)
	}
	return recommendation.Constraints.Groups[0]
}

func assertFeasibleWithAzureFilesCaveat(t *testing.T, recommendation NodeOptimizationRecommendation) {
	t.Helper()
	if recommendation.Classification != NodeOptimizationClassificationFeasible {
		t.Fatalf("classification = %q, blockers = %#v, constraints = %#v, want feasible", recommendation.Classification, recommendation.Blockers, recommendation.Constraints)
	}
	if !strings.Contains(strings.Join(recommendation.Caveats, " "), "share mount availability, network access, credentials") {
		t.Fatalf("caveats = %#v, want unverified Azure Files mount disclosure", recommendation.Caveats)
	}
	passed := false
	for _, check := range recommendation.VerifiedChecks {
		passed = passed || check == NodeOptimizationCheckPersistentVolume
	}
	if !passed {
		t.Fatalf("verified checks = %#v, want PVC/PV storage topology", recommendation.VerifiedChecks)
	}
}

func TestAzureFilesSharedVolumesAreModeled(t *testing.T) {
	t.Run("legacy azureFile RWX without node affinity", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureFile("orders", "shared", "pv-shared", "azurefile"))
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
		_, recommendations := c.run()
		assertFeasibleWithAzureFilesCaveat(t, storageFixtureRecommendation(recommendations, "user"))
	})

	t.Run("classless static PV", func(t *testing.T) {
		// The confirmed real-world shape: no StorageClass on the PV, no
		// legacy class or provisioned-by annotation, Retain, RWX, no node
		// affinity. StorageClasses are not simulator inputs at all, so a
		// cluster's default class cannot influence the result.
		for _, claimClass := range []*string{nil, new(string)} {
			c := azureFilesTestPool()
			claim, volume := storageFixtureAzureFile("orders", "static", "pv-static", "")
			claim.Spec.StorageClassName = claimClass
			volume.Spec.PersistentVolumeReclaimPolicy = corev1.PersistentVolumeReclaimRetain
			volume.Annotations = nil
			c.addStorage(claim, volume)
			c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "static"))
			_, recommendations := c.run()
			assertFeasibleWithAzureFilesCaveat(t, storageFixtureRecommendation(recommendations, "user"))
		}
	})

	t.Run("Azure Files CSI driver", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureFileCSI("orders", "csi-shared", "pv-csi"))
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "csi-shared"))
		_, recommendations := c.run()
		assertFeasibleWithAzureFilesCaveat(t, storageFixtureRecommendation(recommendations, "user"))
	})

	t.Run("multiple Pods share one claim", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureFile("orders", "shared", "pv-shared", "azurefile"))
		for _, node := range []string{"user-a", "user-b", "user-c", "user-a"} {
			c.pods = append(c.pods, storageFixturePod("orders", "api-"+node+"-"+string(rune('0'+len(c.pods))), node, 500, 1<<30, "shared"))
		}
		_, recommendations := c.run()
		recommendation := storageFixtureRecommendation(recommendations, "user")
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if recommendation.PodsAssigned != 4 {
			t.Fatalf("assigned = %d, want all four sharing Pods", recommendation.PodsAssigned)
		}
	})

	t.Run("several claims across namespaces", func(t *testing.T) {
		c := azureFilesTestPool()
		for _, namespace := range []string{"orders", "billing", "catalog"} {
			c.addStorage(storageFixtureAzureFile(namespace, "shared", "pv-"+namespace, "azurefile"))
			c.pods = append(c.pods, storageFixturePod(namespace, "api", "user-b", 500, 1<<30, "shared"))
		}
		_, recommendations := c.run()
		assertFeasibleWithAzureFilesCaveat(t, storageFixtureRecommendation(recommendations, "user"))
	})

	t.Run("restrictive node affinity is preserved", func(t *testing.T) {
		c := azureFilesTestPool()
		claim, volume := storageFixtureAzureFile("orders", "pinned", "pv-pinned", "azurefile")
		volume.Spec.NodeAffinity = optimizationTestVolumeNodeAffinity(corev1.LabelTopologyZone, corev1.NodeSelectorOpIn, "region-1-2", "region-1-3")
		c.addStorage(claim, volume)
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-b", 500, 1<<30, "pinned"))
		summary, recommendations := c.run()
		recommendation := storageFixtureRecommendation(recommendations, "user")
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if got := summary.Scenarios[0].Simulation.Placements; len(got) != 1 || got[0].NodeName == "user-a" {
			t.Fatalf("placements = %#v, want a destination inside the PV node affinity", got)
		}

		storage, issue := podStorageEligibleNodeNames(c.pods[0], schedulingNodesForPool(BuildNodeOptimizationSchedulingEvidence(c.infos, c.nodes), recommendation.PoolKey), func() *NodeOptimizationStorageEvidence {
			evidence := BuildNodeOptimizationStorageEvidence(c.claims, c.volumes)
			return &evidence
		}(), nil)
		if issue != nil || !storage.azureFiles || strings.Join(storage.eligible, ",") != "user-b,user-c" {
			t.Fatalf("storage = %#v issue = %#v, want eligibility user-b,user-c", storage, issue)
		}
	})
}

func TestAzureFilesRejectsInconsistentEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*corev1.PersistentVolumeClaim, *corev1.PersistentVolume)
		code   string
		mode   string
	}{
		{"claim requests single-node access", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
		}, "access_mode_not_shared", "claim ReadWriteOnce; volume ReadWriteMany"},
		{"volume offers single-node access", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany, corev1.ReadWriteOnce}
		}, "access_mode_not_shared", "claim ReadWriteMany; volume ReadWriteMany,ReadWriteOnce"},
		{"ReadWriteOncePod", func(c *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			c.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOncePod}
			v.Spec.AccessModes = c.Spec.AccessModes
		}, "access_mode_not_shared", "ReadWriteOncePod"},
		{"claim requests a mode the volume lacks", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany, corev1.ReadOnlyMany}
		}, "access_mode_conflict", "claim ReadOnlyMany,ReadWriteMany; volume ReadWriteMany"},
		{"access modes missing", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.AccessModes = nil
		}, "access_mode_evidence_missing", "claim ReadWriteMany; volume unspecified"},
		{"StorageClass contradicts binding", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			class := "managed-csi"
			c.Spec.StorageClassName = &class
		}, "storage_class_conflict", "ReadWriteMany"},
		{"legacy class annotation contradicts binding", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Annotations = map[string]string{legacyStorageClassAnnotation: "other"}
		}, "storage_class_conflict", "ReadWriteMany"},
		{"zone label enforced by VolumeZone", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Labels = map[string]string{corev1.LabelTopologyZone: "region-1-1"}
		}, "pv_topology_labels_unsupported", "ReadWriteMany"},
		{"block volume", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			mode := corev1.PersistentVolumeBlock
			v.Spec.VolumeMode = &mode
		}, "volume_mode_unsupported", "ReadWriteMany"},
		{"two volume sources", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.NFS = &corev1.NFSVolumeSource{Server: "files.internal", Path: "/x"}
		}, "pv_source_ambiguous", "ReadWriteMany"},
		{"claimRef names another claim", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef.Name = "other"
		}, "pv_binding_mismatch", ""},
		{"claimRef UID differs", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef.UID = "uid-other"
		}, "pv_binding_mismatch", ""},
		{"claim is not Bound", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Status.Phase = corev1.ClaimPending
		}, "pvc_not_bound", ""},
		{"claim names a missing volume", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Spec.VolumeName = "pv-absent"
		}, "pv_missing", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := azureFilesTestPool()
			claim, volume := storageFixtureAzureFile("orders", "shared", "pv-shared", "")
			tt.mutate(&claim, &volume)
			c.addStorage(claim, volume)
			c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
			_, recommendations := c.run()
			recommendation := storageFixtureRecommendation(recommendations, "user")
			if recommendation.Classification != NodeOptimizationClassificationInsufficientEvidence || len(recommendation.Assignments) != 0 {
				t.Fatalf("recommendation = %#v, want insufficient evidence without assignments", recommendation)
			}
			group := onlyGroup(t, recommendation)
			if group.Code != tt.code || group.Category != NodeOptimizationConstraintStorage || group.BlockerCode != "pvc_storage_mobility_unproven" {
				t.Fatalf("group = %#v, want storage code %q", group, tt.code)
			}
			if tt.mode != "" && !strings.Contains(group.AccessMode, tt.mode) {
				t.Fatalf("access mode = %q, want %q", group.AccessMode, tt.mode)
			}
		})
	}

	t.Run("missing claim", func(t *testing.T) {
		c := azureFilesTestPool()
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "absent"))
		_, recommendations := c.run()
		if group := onlyGroup(t, storageFixtureRecommendation(recommendations, "user")); group.Code != "pvc_missing" || group.Examples[0].Claim != "orders/absent" {
			t.Fatalf("group = %#v, want pvc_missing for orders/absent", group)
		}
	})
}

func TestUnsupportedStorageSourcesStayInsufficient(t *testing.T) {
	t.Run("unknown RWX CSI driver", func(t *testing.T) {
		c := azureFilesTestPool()
		claim, volume := storageFixtureAzureFileCSI("orders", "shared", "pv-shared")
		volume.Spec.CSI.Driver = "storage.example.test"
		c.addStorage(claim, volume)
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
		_, recommendations := c.run()
		group := onlyGroup(t, storageFixtureRecommendation(recommendations, "user"))
		if group.Code != "pv_source_unsupported" || group.StorageSource != "csi:storage.example.test" || group.AccessMode != "ReadWriteMany" {
			t.Fatalf("group = %#v, want unsupported RWX CSI driver", group)
		}
	})

	t.Run("StorageClass name does not identify the source", func(t *testing.T) {
		c := azureFilesTestPool()
		claim, volume := storageFixtureAzureDisk("orders", "disk", "pv-disk", "region-1-1")
		class := "azurefile"
		claim.Spec.StorageClassName, volume.Spec.StorageClassName = &class, class
		claim.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany}
		volume.Spec.AccessModes = claim.Spec.AccessModes
		c.addStorage(claim, volume)
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "disk"))
		_, recommendations := c.run()
		if group := onlyGroup(t, storageFixtureRecommendation(recommendations, "user")); group.StorageSource != "csi:"+azureDiskDriver {
			t.Fatalf("group = %#v, want the Azure Disk driver despite the azurefile class name", group)
		}
	})

	t.Run("Azure Disk RWO with node affinity", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureDisk("orders", "disk", "pv-disk", "region-1-1"))
		c.pods = append(c.pods, storageFixturePod("orders", "db-0", "user-a", 500, 1<<30, "disk"))
		_, recommendations := c.run()
		group := onlyGroup(t, storageFixtureRecommendation(recommendations, "user"))
		if group.Code != "pv_source_unsupported" || group.StorageSource != "csi:"+azureDiskDriver || group.AccessMode != "ReadWriteOnce" {
			t.Fatalf("group = %#v, want unsupported Azure Disk RWO", group)
		}
	})

	t.Run("mixed Azure Files and Azure Disk in one pool", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureFile("orders", "shared", "pv-shared", "azurefile"))
		c.addStorage(storageFixtureAzureDisk("orders", "disk", "pv-disk", "region-1-1"))
		c.pods = append(c.pods,
			storageFixturePod("orders", "web-0", "user-a", 500, 1<<30, "shared"),
			storageFixturePod("orders", "web-1", "user-b", 500, 1<<30, "shared"),
			storageFixturePod("orders", "db-0", "user-a", 500, 1<<30, "disk"),
		)
		_, recommendations := c.run()
		recommendation := storageFixtureRecommendation(recommendations, "user")
		group := onlyGroup(t, recommendation)
		if recommendation.Classification != NodeOptimizationClassificationInsufficientEvidence ||
			group.StorageSource != "csi:"+azureDiskDriver || group.PodCount != 1 || recommendation.Constraints.AffectedPodCount != 1 {
			t.Fatalf("recommendation = %#v, want only the Azure Disk Pod reported", recommendation.Constraints)
		}
	})

	t.Run("generic in-tree source", func(t *testing.T) {
		c := azureFilesTestPool()
		claim, volume := storageFixtureAzureFile("orders", "legacy", "pv-legacy", "")
		volume.Spec.AzureFile = nil
		volume.Spec.AzureDisk = &corev1.AzureDiskVolumeSource{DiskName: storageFixtureSensitive, DataDiskURI: storageFixtureSensitive}
		c.addStorage(claim, volume)
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "legacy"))
		_, recommendations := c.run()
		if group := onlyGroup(t, storageFixtureRecommendation(recommendations, "user")); group.StorageSource != "azureDisk (in-tree)" {
			t.Fatalf("group = %#v, want in-tree azureDisk", group)
		}
	})
}

func TestUnrelatedStorageDoesNotInvalidateIndependentPools(t *testing.T) {
	t.Run("unreferenced Azure Disk in the same cluster", func(t *testing.T) {
		c := azureFilesTestPool()
		c.addStorage(storageFixtureAzureDisk("orders", "unused", "pv-unused", "region-1-1"))
		c.addStorage(storageFixtureAzureFile("orders", "shared", "pv-shared", "azurefile"))
		c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
		_, recommendations := c.run()
		assertFeasibleWithAzureFilesCaveat(t, storageFixtureRecommendation(recommendations, "user"))
	})

	t.Run("unsupported storage isolated to another pool", func(t *testing.T) {
		summary, recommendations := syntheticAKSStorageCluster().run()
		user := storageFixtureRecommendation(recommendations, "user")
		system := storageFixtureRecommendation(recommendations, "system")
		assertFeasibleWithAzureFilesCaveat(t, user)
		if user.PodsAssigned != 201 || !strings.Contains(strings.Join(user.Caveats, " "), "42 Pods mount shared Azure Files volumes") {
			t.Fatalf("user assigned = %d caveats = %#v, want 201 Pods with 42 on Azure Files", user.PodsAssigned, user.Caveats)
		}
		group := onlyGroup(t, system)
		if system.Classification != NodeOptimizationClassificationInsufficientEvidence ||
			group.StorageSource != "csi:"+azureDiskDriver || group.Examples[0].Pod != "monitoring/prometheus-0" {
			t.Fatalf("system = %#v, want insufficient evidence for the Azure Disk Pod only", system.Constraints)
		}
		if len(summary.Warnings) != 1 {
			t.Fatalf("warnings = %#v, want one bounded system-pool warning", summary.Warnings)
		}
	})
}

func TestNFSAndLocalStorageBehaviorIsUnchanged(t *testing.T) {
	info0, node0 := topologySpreadTestNode("node-0", "userpool", "worker-0", "zone-a", "centralus")
	info1, node1 := topologySpreadTestNode("node-1", "userpool", "worker-1", "zone-a", "centralus")
	infos, nodes := []models.NodeInfo{info0, info1}, []corev1.Node{node0, node1}

	t.Run("shared NFS RWX remains portable", func(t *testing.T) {
		claim, volume := boundOptimizationTestVolume("apps", "data", "pv-data", nil)
		pods := []corev1.Pod{pvcBackedOptimizationTestPod("apps", "a", "node-0", "data"), pvcBackedOptimizationTestPod("apps", "b", "node-1", "data")}
		got := buildStorageAwareOptimizationScenarios(infos, nodes, pods, []corev1.PersistentVolumeClaim{claim}, []corev1.PersistentVolume{volume})
		if len(got.Scenarios) != 1 || !got.Scenarios[0].Simulation.PlacementFound {
			t.Fatalf("summary = %#v, want shared NFS placement", got)
		}
		if strings.Contains(strings.Join(got.Scenarios[0].SchedulingCaveats, " "), "Azure Files") {
			t.Fatalf("caveats = %#v, NFS must not carry the Azure Files disclosure", got.Scenarios[0].SchedulingCaveats)
		}
	})

	t.Run("local PV without affinity still fails closed", func(t *testing.T) {
		claim, volume := boundOptimizationTestVolume("apps", "data", "pv-data", nil)
		volume.Spec.NFS = nil
		volume.Spec.Local = &corev1.LocalVolumeSource{Path: "/mnt/data"}
		pod := pvcBackedOptimizationTestPod("apps", "a", "node-0", "data")
		got := buildStorageAwareOptimizationScenarios(infos, nodes, []corev1.Pod{pod}, []corev1.PersistentVolumeClaim{claim}, []corev1.PersistentVolume{volume})
		if len(got.Scenarios) != 0 || !strings.Contains(constraintEvidenceText(got), "local_pv_without_node_affinity") {
			t.Fatalf("summary = %#v, want local PV fail-closed", got)
		}
	})
}

func TestAzureFilesWithoutSchedulingEvidenceStaysInsufficient(t *testing.T) {
	c := azureFilesTestPool()
	c.addStorage(storageFixtureAzureFile("orders", "shared", "pv-shared", "azurefile"))
	c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
	summary := BuildNMinusOneNodeOptimizationScenariosFromSnapshots(c.infos, c.pods)
	recommendation := storageFixtureRecommendation(BuildNodeOptimizationRecommendations(summary, c.pods), "user")
	group := onlyGroup(t, recommendation)
	if recommendation.Classification != NodeOptimizationClassificationInsufficientEvidence || group.Code != "pod_volume_unsupported" {
		t.Fatalf("recommendation = %#v, want insufficient evidence without PVC/PV evidence", recommendation)
	}
	if recommendation.CapacityObservation != nil {
		t.Fatalf("capacity observation = %#v, want none without Node scheduling evidence", recommendation.CapacityObservation)
	}
}

func TestStorageEvidenceNeverRetainsSourceSecrets(t *testing.T) {
	c := syntheticAKSStorageCluster()
	// Add every unsupported variant so their evidence is retained too.
	claim, volume := storageFixtureAzureFileCSI("orders", "unknown-driver", "pv-unknown")
	volume.Spec.CSI.Driver = "storage.example.test"
	c.addStorage(claim, volume)
	c.pods = append(c.pods, storageFixturePod("orders", "unknown-0", "aks-user-00", 100, 1<<20, "unknown-driver"))
	claim, volume = storageFixtureAzureFile("orders", "zoned", "pv-zoned", "")
	volume.Labels = map[string]string{corev1.LabelTopologyZone: "region-1-1"}
	c.addStorage(claim, volume)
	c.pods = append(c.pods, storageFixturePod("orders", "zoned-0", "aks-user-01", 100, 1<<20, "zoned"))

	summary, recommendations := c.run()
	raw, err := json.Marshal(struct {
		Summary         NodeOptimizationSnapshotSummary
		Recommendations []NodeOptimizationRecommendation
	}{summary, recommendations})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), storageFixtureSensitive) || strings.Contains(string(raw), "dir_mode") {
		t.Fatalf("retained evidence contains a storage secret, share name, volume handle or mount option")
	}
	if !strings.Contains(string(raw), "csi:storage.example.test") || !strings.Contains(string(raw), "pv_topology_labels_unsupported") {
		t.Fatalf("expected the unsupported variants to be reported")
	}
}
