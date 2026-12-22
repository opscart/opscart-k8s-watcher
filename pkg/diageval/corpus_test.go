package diageval

import (
	"slices"
	"testing"
)

func mustLoad(t *testing.T, set Set) []Incident {
	t.Helper()
	incidents, err := Load(set)
	if err != nil {
		t.Fatal(err)
	}
	return incidents
}

// The sets stay apart: ids are unique, a family belongs to one side only, a
// format variation names an incident of its own family, and the held-out set
// is at least a fifth of the distinct families.
func TestCorpusSets(t *testing.T) {
	known, heldout := map[string]Incident{}, mustLoad(t, HeldOut)
	families := map[string]Set{}
	all := append(append(mustLoad(t, Regression), mustLoad(t, Development)...), heldout...)
	kinds := map[string]int{}
	for _, in := range all {
		if _, ok := known[in.ID]; ok {
			t.Errorf("%s is defined twice", in.ID)
		}
		known[in.ID] = in
		kinds[in.Kind()]++
		side := in.Set
		if side == Regression {
			side = Development
		}
		if s, ok := families[in.Family]; ok && s != side {
			t.Errorf("family %s is in the %s and %s sets", in.Family, s, side)
		} else if ok && in.VariantOf == "" {
			t.Errorf("%s repeats family %s without variant-of", in.ID, in.Family)
		}
		families[in.Family] = side
	}
	out := 0
	for _, set := range families {
		if set == HeldOut {
			out++
		}
	}
	for _, in := range all {
		if in.VariantOf != "" && known[in.VariantOf].Family != in.Family {
			t.Errorf("%s: variant of %s, another family", in.ID, in.VariantOf)
		}
		for _, p := range append(slices.Clone(in.Primary), in.Recovered...) {
			if p >= len(in.TargetLog()) {
				t.Errorf("%s: marked line %d of %d", in.ID, p, len(in.TargetLog()))
			}
		}
	}
	t.Logf("%d incidents, %d families, %d held out; %v", len(all), len(families), out, kinds)
	if len(all) < 250 || 5*out < len(families) {
		t.Errorf("%d incidents, %d of %d families held out", len(all), out, len(families))
	}
}

// The held-out incidents are the ones frozen before the engine changed.
func TestHeldOutFrozen(t *testing.T) {
	want, err := fixtures.ReadFile("testdata/heldout.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Digest(HeldOut); err != nil || got != string(want) {
		t.Fatalf("held-out fixtures changed (%v):\n%s", err, got)
	}
}
