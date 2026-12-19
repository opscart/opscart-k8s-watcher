package analyzer

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// boundAzureFile is an Azure Files RWX claim whose binding the PV controller
// completed, shaped like the verified AKS observation: the claim names the
// cluster default class, the bound volume another class.
func boundAzureFile(claimClass, volumeClass string) (corev1.PersistentVolumeClaim, corev1.PersistentVolume) {
	claim, volume := storageFixtureAzureFile("orders", "shared", "pv-shared", "")
	if claimClass != "" {
		claim.Spec.StorageClassName = &claimClass
	}
	volume.Spec.StorageClassName = volumeClass
	claim.Annotations = map[string]string{persistentVolumeClaimBindCompletedAnnotation: "yes"}
	return claim, volume
}

func runBoundClaim(claim corev1.PersistentVolumeClaim, volume corev1.PersistentVolume) NodeOptimizationRecommendation {
	c := azureFilesTestPool()
	c.addStorage(claim, volume)
	c.pods = append(c.pods, storageFixturePod("orders", "api", "user-a", 500, 1<<30, "shared"))
	_, recommendations := c.run()
	return storageFixtureRecommendation(recommendations, "user")
}

func TestBoundAzureFilesClaimStorageClassResolution(t *testing.T) {
	t.Run("matching classes", func(t *testing.T) {
		recommendation := runBoundClaim(boundAzureFile("azurefile", "azurefile"))
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if len(recommendation.ConfigurationWarnings) != 0 {
			t.Fatalf("warnings = %v, want none", recommendation.ConfigurationWarnings)
		}
	})

	t.Run("both classes absent", func(t *testing.T) {
		recommendation := runBoundClaim(boundAzureFile("", ""))
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if len(recommendation.ConfigurationWarnings) != 0 {
			t.Fatalf("warnings = %v, want none", recommendation.ConfigurationWarnings)
		}
	})

	t.Run("valid existing binding with differing classes", func(t *testing.T) {
		recommendation := runBoundClaim(boundAzureFile("default", "azurefile"))
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		warnings := strings.Join(recommendation.ConfigurationWarnings, " ")
		for _, want := range []string{"orders/shared", `claim class "default"`, `volume class "azurefile"`, "regardless of StorageClass names"} {
			if !strings.Contains(warnings, want) {
				t.Fatalf("warnings = %v, want %q", recommendation.ConfigurationWarnings, want)
			}
		}
		if strings.Contains(warnings, storageFixtureSensitive) {
			t.Fatalf("warnings leak source attributes: %v", recommendation.ConfigurationWarnings)
		}
	})

	t.Run("legacy annotation resolves to the same class", func(t *testing.T) {
		claim, volume := boundAzureFile("default", "azurefile")
		claim.Annotations[legacyStorageClassAnnotation] = "azurefile"
		recommendation := runBoundClaim(claim, volume)
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if len(recommendation.ConfigurationWarnings) != 0 {
			t.Fatalf("warnings = %v, want none: the beta annotation wins over the spec field", recommendation.ConfigurationWarnings)
		}
	})

	t.Run("legacy volume annotation differs", func(t *testing.T) {
		claim, volume := boundAzureFile("azurefile", "azurefile")
		volume.Annotations = map[string]string{legacyStorageClassAnnotation: "azurefile-premium"}
		recommendation := runBoundClaim(claim, volume)
		assertFeasibleWithAzureFilesCaveat(t, recommendation)
		if !strings.Contains(strings.Join(recommendation.ConfigurationWarnings, " "), `volume class "azurefile-premium"`) {
			t.Fatalf("warnings = %v, want the annotated volume class", recommendation.ConfigurationWarnings)
		}
	})
}

func TestBoundAzureFilesClaimStorageClassMismatchFailsClosed(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*corev1.PersistentVolumeClaim, *corev1.PersistentVolume)
		wantCode  string
	}{
		{"binding not recorded complete", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			delete(c.Annotations, persistentVolumeClaimBindCompletedAnnotation)
		}, "storage_class_conflict"},
		{"incorrect claim UID", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef.UID = types.UID("uid-other")
		}, "pv_binding_mismatch"},
		{"incorrect claim namespace", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef.Namespace = "billing"
		}, "pv_binding_mismatch"},
		{"incorrect claim name", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef.Name = "other"
		}, "pv_binding_mismatch"},
		{"missing claimRef", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.ClaimRef = nil
		}, "pv_binding_mismatch"},
		{"unbound claim", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Status.Phase = corev1.ClaimPending
		}, "pvc_not_bound"},
		{"volume not Bound", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Status.Phase = corev1.VolumeReleased
		}, "pv_binding_mismatch"},
		{"missing volume name", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			c.Spec.VolumeName = ""
		}, "pvc_volume_name_missing"},
		{"unsupported storage source", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.PersistentVolumeSource = corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "storage.example.csi", VolumeHandle: "h"}}
		}, "pv_source_unsupported"},
		{"class name alone never identifies the driver", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Spec.PersistentVolumeSource = corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: azureDiskDriver, VolumeHandle: "h"}}
		}, "pv_source_unsupported"},
		{"single-node access", func(c *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			c.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
			v.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}
		}, "access_mode_not_shared"},
		{"block claim", func(c *corev1.PersistentVolumeClaim, _ *corev1.PersistentVolume) {
			block := corev1.PersistentVolumeBlock
			c.Spec.VolumeMode = &block
		}, "volume_mode_unsupported"},
		{"zonal volume labels", func(_ *corev1.PersistentVolumeClaim, v *corev1.PersistentVolume) {
			v.Labels = map[string]string{corev1.LabelTopologyZone: "region-1-1"}
		}, "pv_topology_labels_unsupported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claim, volume := boundAzureFile("default", "azurefile")
			tt.configure(&claim, &volume)
			recommendation := runBoundClaim(claim, volume)
			if recommendation.Classification != NodeOptimizationClassificationInsufficientEvidence {
				t.Fatalf("classification = %q, want insufficient evidence", recommendation.Classification)
			}
			if group := onlyGroup(t, recommendation); group.Code != tt.wantCode {
				t.Fatalf("code = %q, want %q", group.Code, tt.wantCode)
			}
		})
	}
}

func TestBoundAzureDiskClaimKeepsSafetyBehavior(t *testing.T) {
	c := azureFilesTestPool()
	claim, volume := storageFixtureAzureDisk("orders", "data", "pv-disk", "region-1-1")
	other := "default"
	claim.Spec.StorageClassName = &other
	claim.Annotations = map[string]string{persistentVolumeClaimBindCompletedAnnotation: "yes"}
	c.addStorage(claim, volume)
	c.pods = append(c.pods, storageFixturePod("orders", "db", "user-a", 500, 1<<30, "data"))
	_, recommendations := c.run()
	recommendation := storageFixtureRecommendation(recommendations, "user")
	if recommendation.Classification != NodeOptimizationClassificationInsufficientEvidence || onlyGroup(t, recommendation).Code != "pv_source_unsupported" {
		t.Fatalf("recommendation = %#v, want Azure Disk to stay unsupported", recommendation)
	}
}

func TestStorageClassMismatchWarningIsBounded(t *testing.T) {
	claims := map[string]string{}
	for _, name := range []string{"a/one", "b/two", "c/three", "d/four", "e/five"} {
		claims[name] = name + " (detail)"
	}
	warning := storageClassMismatchWarning(claims)
	if !strings.HasPrefix(warning, "5 bound Azure Files PersistentVolumeClaims") || !strings.Contains(warning, "and 2 more") || strings.Contains(warning, "e/five") {
		t.Fatalf("warning = %q, want five counted, three named in order", warning)
	}
	if storageClassMismatchWarning(nil) != "" {
		t.Fatal("no mismatches must produce no warning")
	}
}
