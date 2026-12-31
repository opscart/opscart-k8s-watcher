package compare

import (
	"reflect"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
)

// Volume source types compared field by field, as Kubernetes names them.
const (
	volumeConfigMap = "configMap"
	volumeSecret    = "secret"
	volumePVC       = "persistentVolumeClaim"
)

// volumeSource names the declared source type, or "" when the object uses
// one this version of the Kubernetes API types does not know.
func volumeSource(v *corev1.VolumeSource) string {
	switch {
	case v.ConfigMap != nil:
		return volumeConfigMap
	case v.Secret != nil:
		return volumeSecret
	case v.PersistentVolumeClaim != nil:
		return volumePVC
	}
	// Every field of VolumeSource is a pointer to one source type.
	source := reflect.ValueOf(v).Elem()
	for i := range source.NumField() {
		if !source.Field(i).IsNil() {
			name, _, _ := strings.Cut(source.Type().Field(i).Tag.Get("json"), ",")
			return name
		}
	}
	return ""
}

func (c *comparer) volumes(ref, tgt []corev1.Volume) {
	match(ref, tgt, func(v *corev1.Volume) string { return v.Name }, func(name string, r, t []*corev1.Volume) {
		at := Location{Item: name}
		if len(r) > 1 || len(t) > 1 {
			c.unavailable(FieldVolumePresence, at, ReasonDuplicateIdentity)
			return
		}
		if c.presence(FieldVolumePresence, at, len(r) > 0, len(t) > 0) {
			c.volume(at, &r[0].VolumeSource, &t[0].VolumeSource)
		}
	})
}

func (c *comparer) volume(at Location, ref, tgt *corev1.VolumeSource) {
	r, t := volumeSource(ref), volumeSource(tgt)
	if r == "" || t == "" {
		c.unavailable(FieldVolumeSource, at, ReasonUnrecognized)
		return
	}
	c.text(FieldVolumeSource, at, r, t)
	if r != t {
		return
	}
	switch r {
	case volumeConfigMap:
		c.limit(CategoryConfigMapContents)
		a, b := ref.ConfigMap, tgt.ConfigMap
		c.text(FieldVolumeConfigMapName, at, a.Name, b.Name)
		c.flag(FieldVolumeOptional, at, deref(a.Optional), deref(b.Optional))
		optional(c, FieldVolumeDefaultMode, at, a.DefaultMode, b.DefaultMode, formatMode)
		c.volumeItems(at, a.Items, b.Items)
	case volumeSecret:
		c.limit(CategorySecretContents)
		a, b := ref.Secret, tgt.Secret
		c.text(FieldVolumeSecretName, at, a.SecretName, b.SecretName)
		c.flag(FieldVolumeOptional, at, deref(a.Optional), deref(b.Optional))
		optional(c, FieldVolumeDefaultMode, at, a.DefaultMode, b.DefaultMode, formatMode)
		c.volumeItems(at, a.Items, b.Items)
	case volumePVC:
		a, b := ref.PersistentVolumeClaim, tgt.PersistentVolumeClaim
		c.text(FieldVolumePVCClaim, at, a.ClaimName, b.ClaimName)
		c.flag(FieldVolumePVCReadOnly, at, a.ReadOnly, b.ReadOnly)
	default:
		// The remaining types are compared as a whole. That can prove them
		// equal, but a difference is not itemized, and the content can be
		// anything, so it is not shown.
		if equality.Semantic.DeepEqual(ref, tgt) {
			c.same()
			return
		}
		c.limit(CategoryVolumeDetails)
		hidden := Value{State: ValueProtected}
		c.differ(FieldVolumeDetails, at, hidden, hidden)
	}
}

// volumeItems compares which keys are projected, by the path each appears
// at. No items means every key, which is different from any list.
func (c *comparer) volumeItems(at Location, ref, tgt []corev1.KeyToPath) {
	selection := func(items []corev1.KeyToPath) string {
		if len(items) == 0 {
			return "all keys"
		}
		return "selected keys"
	}
	c.text(FieldVolumeSelection, at, selection(ref), selection(tgt))
	if len(ref) == 0 || len(tgt) == 0 {
		return
	}
	match(ref, tgt, func(k *corev1.KeyToPath) string { return k.Path }, func(path string, r, t []*corev1.KeyToPath) {
		at := at
		at.Key = c.place(path)
		if len(r) > 1 || len(t) > 1 {
			c.unavailable(FieldVolumeItemPresence, at, ReasonDuplicateIdentity)
			return
		}
		if !c.presence(FieldVolumeItemPresence, at, len(r) > 0, len(t) > 0) {
			return
		}
		c.text(FieldVolumeItemKey, at, r[0].Key, t[0].Key)
		optional(c, FieldVolumeItemMode, at, r[0].Mode, t[0].Mode, formatMode)
	})
}

// mounts compares a container's mounts by path, which Kubernetes requires to
// be unique within a container.
func (c *comparer) mounts(at Location, ref, tgt []corev1.VolumeMount) {
	match(ref, tgt, func(m *corev1.VolumeMount) string { return m.MountPath }, func(path string, r, t []*corev1.VolumeMount) {
		at := at
		at.Item = c.place(path)
		if len(r) > 1 || len(t) > 1 {
			c.unavailable(FieldMountPresence, at, ReasonDuplicateIdentity)
			return
		}
		if !c.presence(FieldMountPresence, at, len(r) > 0, len(t) > 0) {
			return
		}
		c.text(FieldMountVolume, at, r[0].Name, t[0].Name)
		c.flag(FieldMountReadOnly, at, r[0].ReadOnly, t[0].ReadOnly)
		c.text(FieldMountSubPath, at, r[0].SubPath, t[0].SubPath)
		c.text(FieldMountSubPathExpr, at, r[0].SubPathExpr, t[0].SubPathExpr)
	})
}
