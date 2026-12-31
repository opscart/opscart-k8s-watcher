package compare

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func configMap(name string, data map[string]string, edit ...func(*corev1.ConfigMap)) *corev1.ConfigMap {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name}, Data: data}
	for _, e := range edit {
		e(cm)
	}
	return cm
}

func binary(data map[string][]byte) func(*corev1.ConfigMap) {
	return func(cm *corev1.ConfigMap) { cm.BinaryData = data }
}

func immutable(v bool) func(*corev1.ConfigMap) {
	return func(cm *corev1.ConfigMap) { cm.Immutable = &v }
}

// read is a complete read of namespace through r. Edits make it anything else.
func read(r *ConfigMapReducer, s Side, cms []*corev1.ConfigMap, edit ...func(*ConfigMapInventory)) ConfigMapSide {
	out := ConfigMapSide{Side: s, Inventory: ConfigMapInventory{State: ConfigMapReadComplete}}
	for _, cm := range cms {
		cm = cm.DeepCopy()
		cm.Namespace = s.Namespace
		out.Inventory.Items = append(out.Inventory.Items, r.Reduce(cm))
	}
	for _, e := range edit {
		e(&out.Inventory)
	}
	return out
}

func failed(state ConfigMapReadState, failure clusterstate.Failure) func(*ConfigMapInventory) {
	return func(i *ConfigMapInventory) { i.State, i.Failure = state, failure }
}

func unread(r *ConfigMapReducer, namespace, name string) func(*ConfigMapInventory) {
	return func(i *ConfigMapInventory) { i.Items = append(i.Items, r.Unread(namespace, name)) }
}

func mustCompareConfigMaps(t testing.TB, ref, tgt ConfigMapSide) *ConfigMapResult {
	t.Helper()
	result, err := CompareConfigMaps(ConfigMapRequest{Reference: ref, Target: tgt})
	if err != nil {
		t.Fatal(err)
	}
	checkConfigMaps(t, result)
	return result
}

// checkConfigMaps holds what must be true of every result in every test.
func checkConfigMaps(t testing.TB, r *ConfigMapResult) {
	t.Helper()
	s := r.Summary
	if s.Total != len(r.ConfigMaps) || s.Total != s.Unchanged+s.Changed+s.ReferenceOnly+s.TargetOnly+s.Incomplete+s.NotComparable {
		t.Errorf("inconsistent summary %+v for %d rows", s, len(r.ConfigMaps))
	}
	proven := func(side ConfigMapScope) bool {
		return side.Read == ConfigMapReadComplete && side.NamespaceState == NamespaceExists
	}
	for i, row := range r.ConfigMaps {
		if i > 0 && r.ConfigMaps[i-1].Name >= row.Name {
			t.Errorf("rows are not in name order at %s", row.Name)
		}
		c := row.Coverage
		if c.Keys != c.Compared+c.Unavailable {
			t.Errorf("%s: inconsistent coverage %+v", row.Name, c)
		}
		listed := len(row.Keys) > 0 || row.Immutable != nil
		if d := row.Drift; d != nil && len(row.Keys) != d.Changed+d.ReferenceOnly+d.TargetOnly || d == nil && listed {
			t.Errorf("%s: drift %+v for keys %+v", row.Name, d, row.Keys)
		}
		ok := false
		switch row.Status {
		case ConfigMapUnchanged:
			ok = c.Complete && !listed && len(row.Gaps) == 0
		case ConfigMapChanged:
			ok = listed && c.Complete == (len(row.Gaps) == 0)
		case ConfigMapIncomplete:
			ok = !listed && !c.Complete && len(row.Gaps) > 0
		case ConfigMapReferenceOnly:
			ok = !listed && !c.Complete && row.TargetKeys == nil && proven(r.Target)
		case ConfigMapTargetOnly:
			ok = !listed && !c.Complete && row.ReferenceKeys == nil && proven(r.Reference)
		case ConfigMapNotComparable:
			ok = !listed && !c.Complete && len(row.Gaps) > 0
		}
		if !ok {
			t.Errorf("%s: a row that its status does not allow: %+v", row.Name, row)
		}
	}
}

// pairOfConfigMaps compares two ConfigMaps as the same one in two namespaces
// of one cluster and returns the only row.
func pairOfConfigMaps(t testing.TB, ref, tgt *corev1.ConfigMap) ConfigMap {
	t.Helper()
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	ref.Name, tgt.Name = "settings", "settings"
	result := mustCompareConfigMaps(t, read(r, side("c1", "dev", snap), []*corev1.ConfigMap{ref}),
		read(r, side("c1", "qe", snap), []*corev1.ConfigMap{tgt}))
	if len(result.ConfigMaps) != 1 {
		t.Fatalf("rows = %+v, want one", result.ConfigMaps)
	}
	return result.ConfigMaps[0]
}

func statuses(r *ConfigMapResult) map[string]ConfigMapStatus {
	out := map[string]ConfigMapStatus{}
	for _, row := range r.ConfigMaps {
		out[row.Name] = row.Status
	}
	return out
}
