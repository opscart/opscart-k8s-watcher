package compare

import (
	"regexp"
	"slices"
	"strconv"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// comparer records one pair's fields in its row. Every comparison counts
// exactly one field, except that an optional field neither side declares is
// not applicable and is not counted.
type comparer struct {
	row         *Workload
	limitations []Category
	hidden      int // paths replaced by place
}

var absent = Value{State: ValueAbsent}

func declared(text string) Value { return Value{State: ValueDeclared, Text: text} }

func (c *comparer) same() { c.row.Coverage.Matching++ }

// embedded finds the syntax that carries credentials in a URL or a query:
// user information, parameters, fragments and their encoded forms. Kubernetes
// accepts any text in fields such as a probe's path, host and service, or a
// mount's subpath. No name, reference or setting needs this syntax.
var embedded = regexp.MustCompile(`[@=?&;#]|://|%[0-9A-Fa-f]{2}`)

// place returns a free-text path for use in a Location, or a numbered
// stand-in, which keeps locations unique.
func (c *comparer) place(path string) string {
	if !embedded.MatchString(path) {
		return path
	}
	c.hidden++
	return "(protected path " + strconv.Itoa(c.hidden) + ")"
}

// differ is the only way a value enters a result, so this is where
// protected ones are dropped.
func (c *comparer) differ(id FieldID, at Location, ref, tgt Value) {
	if !visible[id] || embedded.MatchString(ref.Text) {
		ref = conceal(ref)
	}
	if !visible[id] || embedded.MatchString(tgt.Text) {
		tgt = conceal(tgt)
	}
	c.row.Coverage.Different++
	c.row.Differences = append(c.row.Differences, Difference{Field: id, Location: at, Reference: ref, Target: tgt})
}

func conceal(v Value) Value {
	if v.State == ValueDeclared {
		return Value{State: ValueProtected}
	}
	return v
}

func (c *comparer) unavailable(id FieldID, at Location, reason Reason) {
	c.row.Coverage.Unavailable++
	c.row.Unavailable = append(c.row.Unavailable, Gap{Field: id, Location: at, Reason: reason})
}

// limit notes an excluded category that a compared field leads to.
func (c *comparer) limit(category Category) {
	if !slices.Contains(c.limitations, category) {
		c.limitations = append(c.limitations, category)
	}
}

// finish derives the row's status from what was recorded.
func (c *comparer) finish() {
	cov := &c.row.Coverage
	cov.Compared = cov.Matching + cov.Different
	cov.Applicable = cov.Compared + cov.Unavailable
	cov.Complete = cov.Unavailable == 0 && len(c.row.Reasons) == 0
	slices.Sort(c.limitations)
	cov.Limitations = c.limitations
	switch {
	case cov.Different > 0:
		c.row.Configuration = ConfigurationDifferent
	case cov.Complete:
		c.row.Configuration = ConfigurationMatch
	default:
		c.row.Configuration = ConfigurationIncomplete
	}
}

// text compares a string whose empty value means "not declared".
func (c *comparer) text(id FieldID, at Location, ref, tgt string) {
	switch {
	case ref == "" && tgt == "":
	case ref == tgt:
		c.same()
	default:
		c.differ(id, at, optionalText(ref), optionalText(tgt))
	}
}

func optionalText(s string) Value {
	if s == "" {
		return absent
	}
	return declared(s)
}

// flag compares a boolean that always has a value.
func (c *comparer) flag(id FieldID, at Location, ref, tgt bool) {
	if ref == tgt {
		c.same()
		return
	}
	c.differ(id, at, declared(strconv.FormatBool(ref)), declared(strconv.FormatBool(tgt)))
}

// number compares an integer that always has a value.
func (c *comparer) number(id FieldID, at Location, ref, tgt int32) {
	if ref == tgt {
		c.same()
		return
	}
	c.differ(id, at, declared(strconv.Itoa(int(ref))), declared(strconv.Itoa(int(tgt))))
}

// optional compares two pointers; nil is a declaration that is missing, which
// is not the same as a zero value.
func optional[T comparable](c *comparer, id FieldID, at Location, ref, tgt *T, format func(T) string) {
	switch {
	case ref == nil && tgt == nil:
	case ref != nil && tgt != nil && *ref == *tgt:
		c.same()
	default:
		value := func(v *T) Value {
			if v == nil {
				return absent
			}
			return declared(format(*v))
		}
		c.differ(id, at, value(ref), value(tgt))
	}
}

func formatInt32(n int32) string { return strconv.Itoa(int(n)) }
func formatInt64(n int64) string { return strconv.FormatInt(n, 10) }
func formatMode(n int32) string  { return "0" + strconv.FormatInt(int64(n), 8) }

// formatAmount shows 1 and 25% as declared. They are compared as declared
// too: whether they resolve to the same count depends on the replicas.
func formatAmount(v intstr.IntOrString) string { return v.String() }

// formatPort keeps the port named "8080" apart from port 8080.
func formatPort(v intstr.IntOrString) string {
	if v.Type == intstr.String {
		return "name:" + v.StrVal
	}
	return strconv.Itoa(int(v.IntVal))
}

// quantity compares numerically, so 1000m equals 1. The arguments are copies:
// Quantity caches its text and decimal form when read, and the originals are
// shared snapshot objects.
func (c *comparer) quantity(id FieldID, at Location, ref, tgt resource.Quantity, inRef, inTgt bool) {
	switch {
	case !inRef && !inTgt:
	case inRef && inTgt && ref.Cmp(tgt) == 0:
		c.same()
	default:
		value := func(q resource.Quantity, ok bool) Value {
			if !ok {
				return absent
			}
			return declared(q.String())
		}
		c.differ(id, at, value(ref, inRef), value(tgt, inTgt))
	}
}

// protected compares two ordered lists without ever passing on a value.
func (c *comparer) protected(id FieldID, at Location, ref, tgt []string) {
	switch {
	case len(ref) == 0 && len(tgt) == 0:
	case slices.Equal(ref, tgt):
		c.same()
	default:
		value := func(list []string) Value {
			if len(list) == 0 {
				return absent
			}
			return Value{State: ValueProtected}
		}
		c.differ(id, at, value(ref), value(tgt))
	}
}

// presence compares whether something exists on both sides. A missing item
// is one difference: its own fields are then not applicable.
func (c *comparer) presence(id FieldID, at Location, inRef, inTgt bool) (both bool) {
	if inRef && inTgt {
		c.same()
		return true
	}
	value := func(in bool) Value {
		if in {
			return Value{State: ValueDeclared}
		}
		return absent
	}
	c.differ(id, at, value(inRef), value(inTgt))
	return false
}

func deref(b *bool) bool { return b != nil && *b }
