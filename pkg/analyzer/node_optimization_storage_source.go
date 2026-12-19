package analyzer

import (
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// This file identifies a bound PersistentVolume's actual volume source and
// decides whether the simulator models that source. Identification uses
// only the PV spec, never StorageClass names or annotations, and records no
// source attribute: share names, secret references, volume handles, volume
// attributes and mount options are never read into evidence.

// nodeOptimizationStorageKind is a PV source the simulator distinguishes.
type nodeOptimizationStorageKind int

const (
	storageKindUnsupported nodeOptimizationStorageKind = iota
	storageKindNFS
	storageKindLocal
	// storageKindAzureFiles is a shared Azure Files volume: the in-tree
	// azureFile source or the file.csi.azure.com CSI driver.
	storageKindAzureFiles
	storageKindAmbiguous
)

// azureFilesCSIDriver is the Azure Files CSI driver name. With CSI migration
// (GA in Kubernetes 1.26), an in-tree azureFile PV is translated to this
// driver for attach, mount and scheduler volume-limit accounting, so both
// representations are held to the same rules here.
const azureFilesCSIDriver = "file.csi.azure.com"

// nodeOptimizationStorageSource is a PV's identified source and a display
// label that names the source kind or CSI driver and nothing else.
type nodeOptimizationStorageSource struct {
	kind  nodeOptimizationStorageKind
	label string
}

// persistentVolumeSourceKinds lists the source fields set on a PV. The API
// allows exactly one; more than one is contradictory evidence.
func persistentVolumeSourceKinds(source corev1.PersistentVolumeSource) []string {
	var kinds []string
	add := func(set bool, name string) {
		if set {
			kinds = append(kinds, name)
		}
	}
	add(source.GCEPersistentDisk != nil, "gcePersistentDisk")
	add(source.AWSElasticBlockStore != nil, "awsElasticBlockStore")
	add(source.HostPath != nil, "hostPath")
	add(source.Glusterfs != nil, "glusterfs")
	add(source.NFS != nil, "nfs")
	add(source.RBD != nil, "rbd")
	add(source.ISCSI != nil, "iscsi")
	add(source.Cinder != nil, "cinder")
	add(source.CephFS != nil, "cephfs")
	add(source.FC != nil, "fc")
	add(source.Flocker != nil, "flocker")
	add(source.FlexVolume != nil, "flexVolume")
	add(source.AzureFile != nil, "azureFile")
	add(source.VsphereVolume != nil, "vsphereVolume")
	add(source.Quobyte != nil, "quobyte")
	add(source.AzureDisk != nil, "azureDisk")
	add(source.PhotonPersistentDisk != nil, "photonPersistentDisk")
	add(source.PortworxVolume != nil, "portworxVolume")
	add(source.ScaleIO != nil, "scaleIO")
	add(source.Local != nil, "local")
	add(source.StorageOS != nil, "storageos")
	add(source.CSI != nil, "csi")
	return kinds
}

func identifyPersistentVolumeSource(volume corev1.PersistentVolume) nodeOptimizationStorageSource {
	kinds := persistentVolumeSourceKinds(volume.Spec.PersistentVolumeSource)
	switch {
	case len(kinds) == 0:
		return nodeOptimizationStorageSource{kind: storageKindAmbiguous, label: "none"}
	case len(kinds) > 1:
		return nodeOptimizationStorageSource{kind: storageKindAmbiguous, label: strings.Join(kinds, "+")}
	}
	switch kinds[0] {
	case "nfs":
		return nodeOptimizationStorageSource{kind: storageKindNFS, label: "nfs"}
	case "local":
		return nodeOptimizationStorageSource{kind: storageKindLocal, label: "local"}
	case "azureFile":
		return nodeOptimizationStorageSource{kind: storageKindAzureFiles, label: "azureFile (in-tree, migrated to " + azureFilesCSIDriver + ")"}
	case "csi":
		driver := strings.TrimSpace(volume.Spec.CSI.Driver)
		if driver == azureFilesCSIDriver {
			return nodeOptimizationStorageSource{kind: storageKindAzureFiles, label: "csi:" + azureFilesCSIDriver}
		}
		if driver == "" {
			driver = "unknown"
		}
		return nodeOptimizationStorageSource{kind: storageKindUnsupported, label: "csi:" + boundedConstraintText(driver)}
	default:
		return nodeOptimizationStorageSource{kind: storageKindUnsupported, label: kinds[0] + " (in-tree)"}
	}
}

// storageAccessModeLabel names the access modes of a claim and its volume,
// both sides when they differ.
func storageAccessModeLabel(claim corev1.PersistentVolumeClaim, volume corev1.PersistentVolume) string {
	claimModes := accessModeList(claim.Spec.AccessModes)
	volumeModes := accessModeList(volume.Spec.AccessModes)
	if claimModes == volumeModes {
		return claimModes
	}
	return "claim " + claimModes + "; volume " + volumeModes
}

func accessModeList(modes []corev1.PersistentVolumeAccessMode) string {
	if len(modes) == 0 {
		return "unspecified"
	}
	set := make(map[string]struct{}, len(modes))
	for _, mode := range modes {
		set[string(mode)] = struct{}{}
	}
	names := sortedStringSetKeys(set)
	return strings.Join(names, ",")
}

func hasAccessMode(modes []corev1.PersistentVolumeAccessMode, want corev1.PersistentVolumeAccessMode) bool {
	for _, mode := range modes {
		if mode == want {
			return true
		}
	}
	return false
}

// azureFilesSharedVolumeIssue accepts an Azure Files volume as portable
// shared storage only on explicit, consistent evidence:
//
//   - claim and volume both state their access modes, both include
//     ReadWriteMany, neither includes ReadWriteOnce or ReadWriteOncePod, and
//     the claim requests nothing the volume does not offer;
//   - the claim's and volume's StorageClass agree (an empty class on both is
//     valid: a static PV needs no StorageClass);
//   - the volume is a filesystem volume;
//   - the volume carries no zone or region labels, which the scheduler's
//     VolumeZone filter would enforce and the simulator does not model.
//
// PV node affinity is not checked here; the caller applies it to every
// source. Mount availability, network reachability, credentials and
// application behavior on a destination node are not verified.
func azureFilesSharedVolumeIssue(
	claim corev1.PersistentVolumeClaim,
	volume corev1.PersistentVolume,
	source nodeOptimizationStorageSource,
) *nodeOptimizationConstraintIssue {
	claimKey := claim.Namespace + "/" + claim.Name
	accessMode := storageAccessModeLabel(claim, volume)
	issue := func(code, constraint string) *nodeOptimizationConstraintIssue {
		return storageConstraintIssue(code, constraint).withClaim(claimKey).withVolume(volume.Name).withSource(source.label, accessMode)
	}
	if len(claim.Spec.AccessModes) == 0 || len(volume.Spec.AccessModes) == 0 {
		return issue("access_mode_evidence_missing",
			"Azure Files PersistentVolumeClaim or PersistentVolume does not state its access modes, so shared access is not established")
	}
	for _, modes := range [][]corev1.PersistentVolumeAccessMode{claim.Spec.AccessModes, volume.Spec.AccessModes} {
		if hasAccessMode(modes, corev1.ReadWriteOncePod) || hasAccessMode(modes, corev1.ReadWriteOnce) {
			return issue("access_mode_not_shared",
				"Azure Files volume declares single-node access (ReadWriteOnce or ReadWriteOncePod); only ReadWriteMany volumes are modeled as shared")
		}
	}
	if !hasAccessMode(claim.Spec.AccessModes, corev1.ReadWriteMany) || !hasAccessMode(volume.Spec.AccessModes, corev1.ReadWriteMany) {
		return issue("access_mode_not_shared",
			"Azure Files PersistentVolumeClaim and PersistentVolume do not both declare ReadWriteMany")
	}
	for _, mode := range claim.Spec.AccessModes {
		if !hasAccessMode(volume.Spec.AccessModes, mode) {
			return issue("access_mode_conflict",
				"Azure Files PersistentVolumeClaim requests an access mode its PersistentVolume does not offer")
		}
	}
	if claimClass, volumeClass := persistentVolumeClaimClass(claim), persistentVolumeClass(volume); claimClass != volumeClass {
		return issue("storage_class_conflict",
			"Azure Files PersistentVolumeClaim and PersistentVolume name different StorageClasses, which contradicts their binding").
			withDetail("claim class " + quotedClass(claimClass) + ", volume class " + quotedClass(volumeClass))
	}
	if volume.Spec.VolumeMode != nil && *volume.Spec.VolumeMode != corev1.PersistentVolumeFilesystem {
		return issue("volume_mode_unsupported",
			"Azure Files PersistentVolume is not a filesystem volume")
	}
	if labels := persistentVolumeTopologyLabels(volume); len(labels) > 0 {
		return issue("pv_topology_labels_unsupported",
			"Azure Files PersistentVolume carries zone or region labels; VolumeZone scheduling is not modeled").
			withDetail("labels " + strings.Join(labels, ", "))
	}
	return nil
}

// persistentVolumeClass and persistentVolumeClaimClass read the class the
// way Kubernetes binding does: the legacy beta annotation wins over the spec
// field, and an absent class is the empty class. Nothing is defaulted.
const legacyStorageClassAnnotation = "volume.beta.kubernetes.io/storage-class"

func persistentVolumeClass(volume corev1.PersistentVolume) string {
	if class, ok := volume.Annotations[legacyStorageClassAnnotation]; ok {
		return class
	}
	return volume.Spec.StorageClassName
}

func persistentVolumeClaimClass(claim corev1.PersistentVolumeClaim) string {
	if class, ok := claim.Annotations[legacyStorageClassAnnotation]; ok {
		return class
	}
	if claim.Spec.StorageClassName != nil {
		return *claim.Spec.StorageClassName
	}
	return ""
}

func quotedClass(class string) string {
	if class == "" {
		return "(none)"
	}
	return "\"" + boundedConstraintText(class) + "\""
}

var persistentVolumeTopologyLabelKeys = []string{
	corev1.LabelTopologyZone,
	corev1.LabelTopologyRegion,
	corev1.LabelFailureDomainBetaZone,
	corev1.LabelFailureDomainBetaRegion,
}

func persistentVolumeTopologyLabels(volume corev1.PersistentVolume) []string {
	var found []string
	for _, key := range persistentVolumeTopologyLabelKeys {
		if _, ok := volume.Labels[key]; ok {
			found = append(found, key)
		}
	}
	sort.Strings(found)
	return found
}

// azureFilesSchedulingCaveat discloses what a simulation over Azure Files
// volumes does not verify. Translation under CSI migration adds no node
// affinity, and the scheduler counts these volumes against a node's
// file.csi.azure.com CSINode limit only when one is published; CSINode
// objects are not in the snapshot.
func azureFilesSchedulingCaveat(pods int) string {
	return fmt.Sprintf(
		"%d Pods mount shared Azure Files volumes (in-tree azureFile, evaluated as %s under CSI migration, or %s). "+
			"Their placement was modeled, but share mount availability, network access, credentials and application behavior on destination nodes are not verified, "+
			"and CSINode volume limits for %s are not in the snapshot",
		pods, azureFilesCSIDriver, azureFilesCSIDriver, azureFilesCSIDriver,
	)
}
