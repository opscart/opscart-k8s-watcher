package compare

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func envPair(t *testing.T, ref, tgt []corev1.EnvVar) Workload {
	t.Helper()
	return appPair(t, func(c *corev1.Container) { c.Env = ref }, func(c *corev1.Container) { c.Env = tgt })
}

func TestVariableOrderCountsOnlyWhereExpansionDependsOnIt(t *testing.T) {
	host, url, other := literal("HOST", "db"), literal("URL", "tcp://$(HOST)"), literal("OTHER", "1")
	for _, tt := range []struct {
		name     string
		ref, tgt []corev1.EnvVar
		want     []FieldID
	}{
		{"independent", []corev1.EnvVar{host, other}, []corev1.EnvVar{other, host}, nil},
		{"dependency kept", []corev1.EnvVar{host, url, other}, []corev1.EnvVar{other, host, url}, nil},
		{"dependency broken", []corev1.EnvVar{host, url}, []corev1.EnvVar{url, host}, []FieldID{FieldEnvOrder}},
		{"escaped", []corev1.EnvVar{host, literal("URL", "$$(HOST)")}, []corev1.EnvVar{literal("URL", "$$(HOST)"), host}, nil},
		{"unclosed", []corev1.EnvVar{host, literal("URL", "$(HOST")}, []corev1.EnvVar{literal("URL", "$(HOST"), host}, nil},
		{"undeclared name", []corev1.EnvVar{other, literal("URL", "$(NODE)")}, []corev1.EnvVar{literal("URL", "$(NODE)"), other}, nil},
		{"dependency on a reference", []corev1.EnvVar{fromSecret("HOST", "s", "k"), url}, []corev1.EnvVar{url, fromSecret("HOST", "s", "k")}, []FieldID{FieldEnvOrder}},
		{"literal differs too", []corev1.EnvVar{host, url}, []corev1.EnvVar{literal("URL", "udp://$(HOST)"), host}, []FieldID{FieldEnvValue}},
		{"dependency removed", []corev1.EnvVar{host, url}, []corev1.EnvVar{url}, []FieldID{FieldEnvPresence}},
	} {
		wantFields(t, tt.name, envPair(t, tt.ref, tt.tgt), tt.want...)
	}
	w := envPair(t, []corev1.EnvVar{host, url}, []corev1.EnvVar{url, host})
	d := w.Differences[0]
	if d.Location.Item != "URL" || d.Location.Key != "HOST" || d.Reference.Text != "expanded from declaration 1" || d.Target.Text != "declared later, not expanded" {
		t.Errorf("order difference = %+v", d)
	}
}

func TestVariableUses(t *testing.T) {
	for value, want := range map[string][]string{
		"": nil, "$": nil, "plain": nil, "$(A)": {"A"}, "$(A)$(B)": {"A", "B"}, "$$(A)": nil, "$$$(A)": {"A"},
		"$(A": nil, "$x$(A)": {"A"}, "$()": {""}, "a $(A) $$ $(B) $": {"A", "B"},
	} {
		if got := variableUses(value); !slices.Equal(got, want) {
			t.Errorf("%q uses %q, want %q", value, got, want)
		}
	}
}

func TestDuplicateVariables(t *testing.T) {
	one, two := literal("A", "1"), literal("A", "2")
	for _, tt := range []struct {
		name     string
		ref, tgt []corev1.EnvVar
		want     Configuration
	}{
		{"same declarations", []corev1.EnvVar{one, two}, []corev1.EnvVar{one, two}, ConfigurationMatch},
		{"another last declaration", []corev1.EnvVar{one, two}, []corev1.EnvVar{two, one}, ConfigurationDifferent},
		{"same last declaration only", []corev1.EnvVar{one, two}, []corev1.EnvVar{two}, ConfigurationIncomplete},
	} {
		w := envPair(t, tt.ref, tt.tgt)
		if w.Configuration != tt.want {
			t.Errorf("%s: %s, want %s (%+v %+v)", tt.name, w.Configuration, tt.want, w.Differences, w.Unavailable)
		}
	}
	// $(A) sees another of two identical lists of declarations.
	use := literal("B", "$(A)")
	wantFields(t, "use between duplicates", envPair(t, []corev1.EnvVar{one, use, two}, []corev1.EnvVar{one, two, use}), FieldEnvOrder)
}

func TestUnreadableVariableSourceIsUnavailable(t *testing.T) {
	v := []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{}}}
	if w := envPair(t, v, v); w.Configuration != ConfigurationIncomplete || w.Unavailable[0].Reason != ReasonUnrecognized {
		t.Errorf("%s %+v", w.Configuration, w.Unavailable)
	}
	twice := append(v, v[0])
	if w := envPair(t, twice, twice); w.Configuration != ConfigurationIncomplete || w.Unavailable[0].Reason != ReasonDuplicateNames {
		t.Errorf("declared twice: %s %+v %+v", w.Configuration, w.Unavailable, w.Differences)
	}
	from := func(c *corev1.Container) { c.EnvFrom = make([]corev1.EnvFromSource, 1) }
	if w := appPair(t, from, from); w.Configuration != ConfigurationIncomplete || len(w.Unavailable) != 2 {
		t.Errorf("envFrom: %s %+v", w.Configuration, w.Unavailable)
	}
}

func TestBulkSources(t *testing.T) {
	cm := func(name string) corev1.EnvFromSource {
		return corev1.EnvFromSource{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: name}}}
	}
	secret := func(name string) corev1.EnvFromSource {
		return corev1.EnvFromSource{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: name}}}
	}
	type list = []corev1.EnvFromSource
	for _, tt := range []struct {
		name     string
		ref, tgt list
		want     []FieldID
	}{
		{"same", list{cm("a"), secret("a")}, list{cm("a"), secret("a")}, nil},
		{"precedence", list{cm("a"), secret("a")}, list{secret("a"), cm("a")}, []FieldID{FieldEnvFromOrder}},
		{"renamed", list{cm("a"), cm("dev")}, list{cm("a"), cm("qe")}, []FieldID{FieldEnvFromSource}},
		{"renamed and reordered", list{cm("a"), cm("b"), cm("dev")}, list{cm("b"), cm("a"), cm("qe")}, []FieldID{FieldEnvFromOrder, FieldEnvFromSource}},
		{"added", list{cm("a")}, list{cm("a"), cm("b"), cm("c")}, []FieldID{FieldEnvFromSource, FieldEnvFromSource}},
		{"repeated", list{cm("a"), cm("a")}, list{cm("a")}, []FieldID{FieldEnvFromSource}},
	} {
		w := appPair(t, func(c *corev1.Container) { c.EnvFrom = tt.ref }, func(c *corev1.Container) { c.EnvFrom = tt.tgt })
		wantFields(t, tt.name, w, tt.want...)
	}
}
