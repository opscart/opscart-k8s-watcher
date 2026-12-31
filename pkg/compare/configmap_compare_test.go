package compare

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	corev1 "k8s.io/api/core/v1"
)

func one(name string) []*corev1.ConfigMap {
	return []*corev1.ConfigMap{configMap(name, map[string]string{"k": "v"})}
}

func TestConfigMapsPairByExactName(t *testing.T) {
	reference := []*corev1.ConfigMap{
		configMap("b-changed", map[string]string{"k": "1", "same": "x"}), configMap("a-same", map[string]string{"k": "v"}),
		configMap("app-7d4b9", nil), configMap("Case", nil),
	}
	target := []*corev1.ConfigMap{
		configMap("a-same", map[string]string{"k": "v"}), configMap("b-changed", map[string]string{"k": "2", "same": "x"}),
		configMap("app-9f1c2", nil), configMap("case", nil),
	}
	want := map[string]ConfigMapStatus{"a-same": ConfigMapUnchanged, "b-changed": ConfigMapChanged,
		"app-7d4b9": ConfigMapReferenceOnly, "Case": ConfigMapReferenceOnly, "app-9f1c2": ConfigMapTargetOnly, "case": ConfigMapTargetOnly}

	shared := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	for name, sides := range map[string][2]Side{
		"one cluster":                 {side("c1", "dev", shared), side("c1", "qe", shared)},
		"two clusters":                {side("c1", "dev", shared), side("c2", "dev", snapshot("c2", []any{namespace("dev")}))},
		"two clusters and namespaces": {side("c1", "dev", shared), side("c2", "live", snapshot("c2", []any{namespace("live")}))},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewConfigMapReducer()
			result := mustCompareConfigMaps(t, read(r, sides[0], reference), read(r, sides[1], target))
			if got := statuses(result); !maps.Equal(got, want) {
				t.Errorf("rows = %v, want %v", got, want)
			}
			if want := (ConfigMapSummary{Total: 6, Unchanged: 1, Changed: 1, ReferenceOnly: 2, TargetOnly: 2}); result.Summary != want {
				t.Errorf("summary = %+v, want %+v", result.Summary, want)
			}
			if result.Completeness != CompletenessComplete || *result.Reference.ConfigMapCount != 4 || *result.Target.ConfigMapCount != 4 {
				t.Errorf("result = %+v", result)
			}
			if result.Policy != CurrentConfigMapPolicy || !slices.Equal(result.NotCompared, []Category{CategoryGeneratedMetadata, CategoryLabels}) {
				t.Errorf("policy = %s, not compared = %v", result.Policy, result.NotCompared)
			}
		})
	}
}

// The reference has two ConfigMaps. The target has at most "both", and what
// it says about "gone" depends on how it was read.
func TestMissingConfigMapNeedsACompleteReadOfAnExistingNamespace(t *testing.T) {
	const namespaces = clusterstate.ResourceNamespaces
	listed, denied := []any{namespace("shop")}, availability(namespaces, clusterstate.AvailabilityUnavailable, clusterstate.FailurePermission)
	complete := failed(ConfigMapReadComplete, "")
	for _, tt := range []struct {
		name         string
		snapshot     *clusterstate.ClusterSnapshot
		read         func(*ConfigMapInventory)
		has          []*corev1.ConfigMap
		state        NamespaceState
		completeness Completeness
		gone         ConfigMapStatus
		reasons      []Reason
	}{
		{"complete", snapshot("c2", listed), complete, one("both"), NamespaceExists, CompletenessComplete, ConfigMapReferenceOnly, nil},
		{"empty namespace", snapshot("c2", listed), complete, nil, NamespaceExists, CompletenessComplete, ConfigMapReferenceOnly, nil},
		{"nonexistent namespace", snapshot("c2", []any{namespace("shop2")}), complete, nil, NamespaceNotFound, CompletenessComplete,
			ConfigMapNotComparable, []Reason{ReasonTargetNamespaceNotFound}},
		{"namespaces denied", snapshot("c2", listed, denied), complete, nil, NamespaceUnverified, CompletenessComplete,
			ConfigMapNotComparable, []Reason{ReasonTargetNamespaceUnverified}},
		{"stale namespaces", snapshot("c2", listed, availability(namespaces, clusterstate.AvailabilityStale, clusterstate.FailureUnreachable)),
			complete, nil, NamespaceUnverified, CompletenessComplete, ConfigMapNotComparable, []Reason{ReasonTargetNamespaceUnverified}},
		{"no snapshot", nil, complete, nil, NamespaceUnverified, CompletenessComplete,
			ConfigMapNotComparable, []Reason{ReasonTargetNamespaceUnverified}},
		// A ConfigMap can only be in a namespace that exists.
		{"namespaces denied, with ConfigMaps", snapshot("c2", listed, denied), complete, one("both"), NamespaceExists, CompletenessComplete,
			ConfigMapReferenceOnly, nil},
		{"unlisted namespace with ConfigMaps", snapshot("c2", nil), complete, one("both"), NamespaceUnverified, CompletenessComplete,
			ConfigMapNotComparable, []Reason{ReasonTargetNamespaceUnverified}},
		{"partial", snapshot("c2", listed), failed(ConfigMapReadPartial, FailureReadLimit), one("both"), NamespaceExists, CompletenessPartial,
			ConfigMapNotComparable, []Reason{ReasonTargetReadPartial}},
		{"partial without ConfigMaps", snapshot("c2", listed), failed(ConfigMapReadPartial, clusterstate.FailureUnreachable), nil,
			NamespaceExists, CompletenessPartial, ConfigMapNotComparable, []Reason{ReasonTargetReadPartial}},
		{"denied", snapshot("c2", listed), failed(ConfigMapReadUnavailable, clusterstate.FailurePermission), nil, NamespaceExists,
			CompletenessNone, ConfigMapNotComparable, []Reason{ReasonTargetReadUnavailable}},
		{"unreachable", nil, failed(ConfigMapReadUnavailable, clusterstate.FailureUnreachable), nil, NamespaceUnverified,
			CompletenessNone, ConfigMapNotComparable, []Reason{ReasonTargetReadUnavailable, ReasonTargetNamespaceUnverified}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := NewConfigMapReducer()
			ref := read(r, side("c1", "shop", snapshot("c1", listed)), append(one("both"), one("gone")...))
			tgt := read(r, side("c2", "shop", tt.snapshot), tt.has, tt.read)
			result := mustCompareConfigMaps(t, ref, tgt)

			// What was read on both sides is a pair, however the rest went.
			both := tt.gone
			if tt.has != nil {
				both = ConfigMapUnchanged
			}
			if want := map[string]ConfigMapStatus{"both": both, "gone": tt.gone}; !maps.Equal(statuses(result), want) {
				t.Errorf("rows = %v, want %v", statuses(result), want)
			}
			gone := result.ConfigMaps[1]
			if got := reasonsOf(gone); !slices.Equal(got, tt.reasons) {
				t.Errorf("reasons = %v, want %v", got, tt.reasons)
			}
			if gone.ReferenceKeys == nil || *gone.ReferenceKeys != 1 || gone.TargetKeys != nil || gone.Drift != nil {
				t.Errorf("a ConfigMap without a pair = %+v", gone)
			}
			s := result.Target
			if s.NamespaceState != tt.state || s.Read != tgt.Inventory.State || s.Failure != tgt.Inventory.Failure || result.Completeness != tt.completeness {
				t.Errorf("target = %+v, %s", s, result.Completeness)
			}
			if known := s.Read == ConfigMapReadComplete; known != (s.ConfigMapCount != nil) || known && *s.ConfigMapCount != len(tt.has) {
				t.Errorf("target count = %v", s.ConfigMapCount)
			}

			mirrored := mustCompareConfigMaps(t, tgt, ref)
			want := map[ConfigMapStatus]ConfigMapStatus{ConfigMapReferenceOnly: ConfigMapTargetOnly}[tt.gone]
			if want == "" {
				want = tt.gone
			}
			if got := statuses(mirrored)["gone"]; got != want {
				t.Errorf("mirrored = %s, want %s", got, want)
			}
			for _, reason := range reasonsOf(mirrored.ConfigMaps[1]) {
				if !strings.HasPrefix(string(reason), "reference-") {
					t.Errorf("mirrored reason %s names the wrong side", reason)
				}
			}
		})
	}
}

func reasonsOf(row ConfigMap) []Reason {
	var out []Reason
	for _, g := range row.Gaps {
		out = append(out, g.Reason)
	}
	return out
}

// Two failed reads give no rows. That must not look like two empty
// namespaces.
func TestTwoFailedReadsAreNotTwoEmptyNamespaces(t *testing.T) {
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	compare := func(edit ...func(*ConfigMapInventory)) *ConfigMapResult {
		return mustCompareConfigMaps(t, read(r, side("c1", "dev", snap), nil, edit...), read(r, side("c1", "qe", snap), nil, edit...))
	}
	empty := compare()
	if empty.Completeness != CompletenessComplete || *empty.Reference.ConfigMapCount != 0 || *empty.Target.ConfigMapCount != 0 {
		t.Errorf("empty = %+v", empty)
	}
	denied := compare(failed(ConfigMapReadUnavailable, clusterstate.FailurePermission))
	if denied.Completeness != CompletenessNone || denied.Reference.ConfigMapCount != nil || denied.Target.ConfigMapCount != nil ||
		denied.Target.Failure != clusterstate.FailurePermission {
		t.Errorf("denied = %+v", denied)
	}
	if empty.ConfigMaps == nil || denied.ConfigMaps == nil {
		t.Error("rows encode as null")
	}
}

func TestUnreadContents(t *testing.T) {
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	dev, qe := side("c1", "dev", snap), side("c1", "qe", snap)
	result := mustCompareConfigMaps(t,
		read(r, dev, one("half"), unread(r, "dev", "neither"), unread(r, "dev", "only")),
		read(r, qe, nil, unread(r, "qe", "half"), unread(r, "qe", "neither")))
	want := []ConfigMap{
		{Name: "half", Status: ConfigMapIncomplete, ReferenceKeys: ptr(1), Gaps: []ConfigMapGap{{Reason: ReasonTargetContentsNotRead}}},
		{Name: "neither", Status: ConfigMapIncomplete, Gaps: []ConfigMapGap{{Reason: ReasonReferenceContentsNotRead}, {Reason: ReasonTargetContentsNotRead}}},
		// It exists here and not there, whatever it holds.
		{Name: "only", Status: ConfigMapReferenceOnly, Gaps: []ConfigMapGap{{Reason: ReasonReferenceContentsNotRead}}},
	}
	if !reflect.DeepEqual(result.ConfigMaps, want) {
		t.Errorf("rows = %+v, want %+v", result.ConfigMaps, want)
	}
}

func TestDuplicateConfigMapNamesAreNotCompared(t *testing.T) {
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	result := mustCompareConfigMaps(t, read(r, side("c1", "dev", snap), append(one("x"), one("x")...)), read(r, side("c1", "qe", snap), one("x")))
	want := ConfigMap{Name: "x", Status: ConfigMapNotComparable, Gaps: []ConfigMapGap{{Reason: ReasonDuplicateIdentity}}}
	if !reflect.DeepEqual(result.ConfigMaps, []ConfigMap{want}) {
		t.Errorf("rows = %+v", result.ConfigMaps)
	}
}

func TestOnlyTheRootCAIsExcluded(t *testing.T) {
	system := []*corev1.ConfigMap{configMap("istio-ca-root-cert", nil), configMap("kube-root-ca.crt.bak", nil)}
	root := func(ca string) []*corev1.ConfigMap {
		return append([]*corev1.ConfigMap{configMap("kube-root-ca.crt", map[string]string{"ca.crt": ca})}, system...)
	}
	r := NewConfigMapReducer()
	c1 := side("c1", "shop", snapshot("c1", []any{namespace("shop")}))
	c2 := side("c2", "shop", snapshot("c2", []any{namespace("shop")}))
	unproven := side("c2", "shop", nil)
	for _, tt := range []struct {
		name   string
		target ConfigMapSide
		want   Presence
		count  *int
	}{
		{"present", read(r, c2, root("two")), PresencePresent, ptr(2)},
		{"absent", read(r, c2, system), PresenceAbsent, ptr(2)},
		{"partial", read(r, c2, system, failed(ConfigMapReadPartial, FailureReadLimit)), PresenceUnknown, nil},
		{"partial, seen", read(r, c2, root("two"), failed(ConfigMapReadPartial, FailureReadLimit)), PresencePresent, nil},
		{"unverified namespace", read(r, unproven, nil), PresenceUnknown, ptr(0)},
	} {
		result := mustCompareConfigMaps(t, read(r, c1, root("one")), tt.target)
		if want := []ConfigMapExclusion{{Name: "kube-root-ca.crt", Reference: PresencePresent, Target: tt.want}}; !slices.Equal(result.Excluded, want) {
			t.Errorf("%s: excluded = %+v, want %+v", tt.name, result.Excluded, want)
		}
		if got := slices.Sorted(maps.Keys(statuses(result))); !slices.Equal(got, []string{"istio-ca-root-cert", "kube-root-ca.crt.bak"}) {
			t.Errorf("%s: rows = %v", tt.name, got)
		}
		if got := result.Target.ConfigMapCount; (got == nil) != (tt.count == nil) || got != nil && *got != *tt.count {
			t.Errorf("%s: target count = %v", tt.name, got)
		}
	}
	// Excluded or not, a ConfigMap proves its namespace.
	result := mustCompareConfigMaps(t, read(r, c1, one("x")), read(r, unproven, root("two")[:1]))
	if result.Target.NamespaceState != NamespaceExists || result.ConfigMaps[0].Status != ConfigMapReferenceOnly {
		t.Errorf("result = %+v", result)
	}
}

func TestInvalidConfigMapRequests(t *testing.T) {
	snap, other := snapshot("c1", []any{namespace("dev"), namespace("qe")}), snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	dev, qe := side("c1", "dev", snap), side("c1", "qe", snap)
	good := read(r, dev, one("x"))
	inventory := func(i ConfigMapInventory) ConfigMapSide { return ConfigMapSide{Side: qe, Inventory: i} }
	for name, tt := range map[string]struct {
		target ConfigMapSide
		want   error
	}{
		"another reducer":            {read(NewConfigMapReducer(), qe, one("x")), ErrConfigMapReducer},
		"another reducer, unread":    {read(NewConfigMapReducer(), qe, nil, unread(NewConfigMapReducer(), "qe", "x")), ErrConfigMapReducer},
		"zero item":                  {inventory(ConfigMapInventory{State: ConfigMapReadComplete, Items: make([]ReducedConfigMap, 1)}), ErrConfigMapReducer},
		"the other side's items":     {inventory(good.Inventory), ErrConfigMapNamespace},
		"forgotten state":            {inventory(ConfigMapInventory{}), ErrConfigMapRead},
		"unknown state":              {inventory(ConfigMapInventory{State: "x"}), ErrConfigMapRead},
		"complete with a failure":    {read(r, qe, nil, failed(ConfigMapReadComplete, clusterstate.FailurePermission)), ErrConfigMapRead},
		"partial without a failure":  {read(r, qe, nil, failed(ConfigMapReadPartial, "")), ErrConfigMapRead},
		"unavailable with items":     {read(r, qe, one("x"), failed(ConfigMapReadUnavailable, clusterstate.FailurePermission)), ErrConfigMapRead},
		"provider text as a failure": {read(r, qe, nil, failed(ConfigMapReadUnavailable, "GET https://CANARY: refused")), ErrConfigMapRead},
		"no namespace":               {read(r, side("c1", "", snap), nil), ErrNamespace},
		"another cluster's snapshot": {read(r, side("c2", "qe", snap), nil), ErrCluster},
		"two snapshots":              {read(r, side("c1", "qe", other), nil), ErrSnapshot},
	} {
		for _, req := range []ConfigMapRequest{{Reference: good, Target: tt.target}, {Reference: tt.target, Target: good}} {
			result, err := CompareConfigMaps(req)
			if !errors.Is(err, tt.want) || result != nil {
				t.Errorf("%s: result %v, error %v, want %v", name, result, err, tt.want)
			} else if strings.Contains(err.Error(), "CANARY") {
				t.Errorf("%s: the error repeats its input: %v", name, err)
			}
		}
	}
}

// mixedConfigMaps gives two sides with every status that a complete read
// allows, and several differing keys in one ConfigMap.
func mixedConfigMaps() (ref, tgt []*corev1.ConfigMap) {
	keys := map[string]string{"a": "1", "b": "1", "c": "1", "d": "1\n", "same": "1"}
	ref = []*corev1.ConfigMap{configMap("many", keys, binary(map[string][]byte{"m": {1}, "n": {2}})), configMap("same", keys), configMap("old", keys)}
	tgt = []*corev1.ConfigMap{configMap("many", map[string]string{"c": "2", "d": "1", "e": "1", "f": "1", "same": "1", "m": "\x01"},
		binary(map[string][]byte{"n": {3}}), immutable(true)), configMap("same", keys), configMap("new", nil)}
	return ref, tgt
}

func TestConfigMapOutputDoesNotDependOnInputOrderOrKey(t *testing.T) {
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	ref, tgt := mixedConfigMaps()
	var want []byte
	for seed := range uint64(40) {
		random := rand.New(rand.NewPCG(seed, 1))
		for _, l := range [][]*corev1.ConfigMap{ref, tgt} {
			random.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
		}
		r := NewConfigMapReducer()
		result := mustCompareConfigMaps(t, read(r, side("c1", "dev", snap), ref), read(r, side("c1", "qe", snap), tgt))
		result.Namespaces.Reference.Since, result.Namespaces.Target.Since = time.Time{}, time.Time{}
		got, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = got
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("seed %d changed the output:\n%s\n%s", seed, got, want)
		}
	}
}

// A reader reduces both sides at once, and requests can share an input.
func TestConfigMapInputsAreSharedAndNeverModified(t *testing.T) {
	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	ref, tgt := mixedConfigMaps()
	r := NewConfigMapReducer()
	source := ref[0].DeepCopy()
	source.Namespace = "dev"
	before := source.DeepCopy()
	var wg sync.WaitGroup
	var req ConfigMapRequest
	wg.Go(func() { req.Reference = read(r, side("c1", "dev", snap), ref) })
	wg.Go(func() { req.Target = read(r, side("c1", "qe", snap), tgt) })
	for range 4 {
		wg.Go(func() { r.Reduce(source) })
	}
	wg.Wait()
	if !reflect.DeepEqual(source, before) {
		t.Error("Reduce modified the ConfigMap")
	}
	order := slices.Clone(req.Reference.Inventory.Items)
	results := make([]*ConfigMapResult, 8)
	for i := range results {
		wg.Go(func() { results[i], _ = CompareConfigMaps(req) })
	}
	wg.Wait()
	for i, got := range results {
		if got == nil || !reflect.DeepEqual(got, results[0]) {
			t.Errorf("concurrent result %d differs", i)
		}
	}
	if !slices.Equal(order, req.Reference.Inventory.Items) {
		t.Error("CompareConfigMaps reordered its input")
	}
}
