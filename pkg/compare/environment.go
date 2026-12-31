package compare

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// Variable source types, as Kubernetes names them.
const (
	sourceLiteral   = "literal"
	sourceConfigMap = "configMapKeyRef"
	sourceSecret    = "secretKeyRef"
	sourceField     = "fieldRef"
	sourceResource  = "resourceFieldRef"
	sourceUnknown   = ""
)

func envSource(v *corev1.EnvVar) string {
	switch {
	case v.ValueFrom == nil:
		return sourceLiteral
	case v.ValueFrom.ConfigMapKeyRef != nil:
		return sourceConfigMap
	case v.ValueFrom.SecretKeyRef != nil:
		return sourceSecret
	case v.ValueFrom.FieldRef != nil:
		return sourceField
	case v.ValueFrom.ResourceFieldRef != nil:
		return sourceResource
	}
	return sourceUnknown
}

func (c *comparer) env(at Location, ref, tgt []corev1.EnvVar) {
	match(ref, tgt, func(v *corev1.EnvVar) string { return v.Name }, func(name string, r, t []*corev1.EnvVar) {
		at := at
		at.Item = name
		if !c.presence(FieldEnvPresence, at, len(r) > 0, len(t) > 0) {
			return
		}
		if len(r) > 1 || len(t) > 1 {
			c.envDuplicates(at, r, t)
			return
		}
		c.envVar(at, r[0], t[0])
	})
	c.envOrder(at, ref, tgt)
}

func (c *comparer) envVar(at Location, ref, tgt *corev1.EnvVar) {
	r, t := envSource(ref), envSource(tgt)
	if r == sourceUnknown || t == sourceUnknown {
		c.unavailable(FieldEnvSource, at, ReasonUnrecognized)
		return
	}
	c.text(FieldEnvSource, at, r, t)
	if r != t {
		return
	}
	switch r {
	case sourceLiteral:
		if ref.Value == tgt.Value {
			c.same()
			return
		}
		hidden := Value{State: ValueProtected}
		c.differ(FieldEnvValue, at, hidden, hidden)
	case sourceConfigMap:
		c.limit(CategoryConfigMapContents)
		a, b := ref.ValueFrom.ConfigMapKeyRef, tgt.ValueFrom.ConfigMapKeyRef
		c.text(FieldEnvConfigMapName, at, a.Name, b.Name)
		c.text(FieldEnvConfigMapKey, at, a.Key, b.Key)
		c.flag(FieldEnvOptional, at, deref(a.Optional), deref(b.Optional))
	case sourceSecret:
		c.limit(CategorySecretContents)
		a, b := ref.ValueFrom.SecretKeyRef, tgt.ValueFrom.SecretKeyRef
		c.text(FieldEnvSecretName, at, a.Name, b.Name)
		c.text(FieldEnvSecretKey, at, a.Key, b.Key)
		c.flag(FieldEnvOptional, at, deref(a.Optional), deref(b.Optional))
	case sourceField:
		a, b := ref.ValueFrom.FieldRef, tgt.ValueFrom.FieldRef
		c.text(FieldEnvFieldPath, at, a.FieldPath, b.FieldPath)
		c.text(FieldEnvFieldAPIVersion, at, a.APIVersion, b.APIVersion)
	case sourceResource:
		a, b := ref.ValueFrom.ResourceFieldRef, tgt.ValueFrom.ResourceFieldRef
		c.text(FieldEnvResourceContainer, at, a.ContainerName, b.ContainerName)
		c.text(FieldEnvResourceName, at, a.Resource, b.Resource)
		c.quantity(FieldEnvResourceDivisor, at, divisor(a), divisor(b), true, true)
	}
}

// divisor: Kubernetes defines an omitted or zero divisor as 1.
func divisor(s *corev1.ResourceFieldSelector) resource.Quantity {
	if s.Divisor.IsZero() {
		return *resource.NewQuantity(1, resource.DecimalSI)
	}
	return s.Divisor
}

// envDuplicates compares a variable declared more than once. The last
// declaration wins, but an earlier one can already have been expanded into
// another variable:
//
//   - the same declarations in the same order match;
//   - different last declarations differ;
//   - otherwise equivalence cannot be established, and the field is
//     unavailable.
func (c *comparer) envDuplicates(at Location, ref, tgt []*corev1.EnvVar) {
	switch {
	case slices.EqualFunc(ref, tgt, func(a, b *corev1.EnvVar) bool {
		cov := envVarCoverage(a, b)
		return cov.Different == 0 && cov.Unavailable == 0
	}):
		c.same()
	case envVarCoverage(ref[len(ref)-1], tgt[len(tgt)-1]).Different > 0:
		hidden := Value{State: ValueProtected}
		c.differ(FieldEnvDuplicates, at, hidden, hidden)
	default:
		c.unavailable(FieldEnvDuplicates, at, ReasonDuplicateNames)
	}
}

// envVarCoverage applies the rules of envVar without recording anything.
func envVarCoverage(a, b *corev1.EnvVar) Coverage {
	scratch := comparer{row: &Workload{}}
	scratch.envVar(Location{}, a, b)
	return scratch.row.Coverage
}

// expansion is one $(NAME) in the nth declaration of a variable.
type expansion struct {
	variable string
	nth      int
	uses     string
}

// envOrder compares the only effect the order of variables has. Kubernetes
// expands $(NAME) in a literal from the variables declared before it, so
// each such use has the same meaning on both sides exactly when it sees the
// same declaration of NAME. Every other reordering changes nothing.
func (c *comparer) envOrder(at Location, ref, tgt []corev1.EnvVar) {
	r, t := expansions(ref), expansions(tgt)
	if len(r) == 0 || len(t) == 0 {
		return
	}
	var shared []expansion
	for e, use := range r {
		// A use in a literal that differs is already a difference.
		if other, ok := t[e]; ok && use.literal == other.literal {
			shared = append(shared, e)
		}
	}
	slices.SortFunc(shared, func(a, b expansion) int {
		return cmp.Or(cmp.Compare(a.variable, b.variable), cmp.Compare(a.uses, b.uses), cmp.Compare(a.nth, b.nth))
	})
	for _, e := range shared {
		if r[e].sees == t[e].sees {
			c.same()
			continue
		}
		at := at
		at.Item, at.Key = e.variable, e.uses
		if e.nth > 1 {
			at.Key += "#" + strconv.Itoa(e.nth)
		}
		c.differ(FieldEnvOrder, at, declared(expansionText(r[e].sees)), declared(expansionText(t[e].sees)))
	}
}

func expansionText(sees int) string {
	if sees == 0 {
		return "declared later, not expanded"
	}
	return "expanded from declaration " + strconv.Itoa(sees)
}

type expansionUse struct {
	literal string
	sees    int // which declaration of the used variable precedes it, 0 for none
}

// expansions finds the uses of variables declared in the same list. A name
// that is not declared there is skipped: it does not depend on the order,
// and it is text from a protected literal.
func expansions(list []corev1.EnvVar) map[expansion]expansionUse {
	if !slices.ContainsFunc(list, func(v corev1.EnvVar) bool { return strings.Contains(v.Value, "$(") }) {
		return nil
	}
	declaredNames := make(map[string]bool, len(list))
	for i := range list {
		declaredNames[list[i].Name] = true
	}
	out := make(map[expansion]expansionUse)
	seen := make(map[string]int, len(list))
	for i := range list {
		v := &list[i]
		if v.ValueFrom == nil {
			for _, name := range variableUses(v.Value) {
				if declaredNames[name] {
					out[expansion{v.Name, seen[v.Name] + 1, name}] = expansionUse{v.Value, seen[name]}
				}
			}
		}
		seen[v.Name]++
	}
	return out
}

// variableUses returns the names in $(NAME) references. As in Kubernetes,
// $$ is an escaped dollar sign and an unclosed reference is plain text.
func variableUses(value string) []string {
	var names []string
	for i := 0; i+1 < len(value); i++ {
		if value[i] != '$' {
			continue
		}
		i++
		if value[i] != '(' {
			continue // "$$" or a plain dollar sign; its second byte is consumed
		}
		end := strings.IndexByte(value[i:], ')')
		if end < 0 {
			break
		}
		names = append(names, value[i+1:i+end])
		i += end
	}
	return names
}

// envFromSource identifies one envFrom entry. nth separates repeated ones.
type envFromSource struct {
	kind, name, prefix string
	nth                int
}

func (s envFromSource) String() string {
	text := s.kind + "/" + s.name
	if s.prefix != "" {
		text += " prefix " + s.prefix
	}
	return text
}

// envFrom compares the bulk sources. A later source overrides an earlier one
// for a key they share. Which keys they hold is not known here, so any
// change of order counts.
func (c *comparer) envFrom(at Location, ref, tgt []corev1.EnvFromSource) {
	if len(ref)+len(tgt) == 0 {
		return
	}
	refIDs, refOptional := c.envFromSources(at, "reference", ref)
	tgtIDs, tgtOptional := c.envFromSources(at, "target", tgt)
	r, t := commonOrder(refIDs, tgtIDs)
	for _, id := range r {
		c.same() // env_from.source
		at := at
		at.Item = id.String()
		if id.nth > 1 {
			at.Key = "#" + strconv.Itoa(id.nth)
		}
		c.flag(FieldEnvFromOptional, at, refOptional[id], tgtOptional[id])
	}
	if len(r) > 1 {
		if slices.Equal(r, t) {
			c.same()
		} else {
			c.differ(FieldEnvFromOrder, at, declared(joinSources(r)), declared(joinSources(t)))
		}
	}
	// What only one side has is paired in order: a renamed source is one
	// difference, not a removal and an addition.
	refOnly, tgtOnly := without(refIDs, r), without(tgtIDs, r)
	for i := range max(len(refOnly), len(tgtOnly)) {
		at := at
		at.Item = "#" + strconv.Itoa(i+1)
		value := func(list []envFromSource) Value {
			if i >= len(list) {
				return absent
			}
			return declared(list[i].String())
		}
		c.differ(FieldEnvFromSource, at, value(refOnly), value(tgtOnly))
	}
}

func (c *comparer) envFromSources(at Location, side string, list []corev1.EnvFromSource) ([]envFromSource, map[envFromSource]bool) {
	ids := make([]envFromSource, 0, len(list))
	optional := make(map[envFromSource]bool, len(list))
	for i := range list {
		id := envFromSource{prefix: list[i].Prefix, nth: 1}
		var opt *bool
		switch {
		case list[i].ConfigMapRef != nil:
			c.limit(CategoryConfigMapContents)
			id.kind, id.name, opt = "ConfigMap", list[i].ConfigMapRef.Name, list[i].ConfigMapRef.Optional
		case list[i].SecretRef != nil:
			c.limit(CategorySecretContents)
			id.kind, id.name, opt = "Secret", list[i].SecretRef.Name, list[i].SecretRef.Optional
		default:
			at := at
			at.Item, at.Key = "#"+strconv.Itoa(i+1), side
			c.unavailable(FieldEnvFromSource, at, ReasonUnrecognized)
			continue
		}
		for slices.Contains(ids, id) {
			id.nth++
		}
		ids = append(ids, id)
		optional[id] = deref(opt)
	}
	return ids, optional
}

func joinSources(list []envFromSource) string {
	names := make([]string, len(list))
	for i, s := range list {
		names[i] = s.String()
	}
	return strings.Join(names, ", ")
}

func without(list, drop []envFromSource) []envFromSource {
	var out []envFromSource
	for _, s := range list {
		if !slices.Contains(drop, s) {
			out = append(out, s)
		}
	}
	return out
}
