package compare

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// ConfigMapReducer turns ConfigMaps into what a comparison needs, so that a
// reader can drop each object, with its values, as soon as it has it. Create
// one per comparison and use it for both sides: values are represented by
// digests under a random key, and only digests of the same reducer can be
// compared. It is safe for concurrent use.
type ConfigMapReducer struct {
	key sealed[digestKey]
}

// digestKey is always held by pointer: its identity tells reducers apart.
type digestKey [sha256.Size]byte

type digest [sha256.Size]byte

// NewConfigMapReducer returns a reducer with a new random key.
func NewConfigMapReducer() *ConfigMapReducer {
	key := new(digestKey)
	rand.Read(key[:]) // never returns an error
	return &ConfigMapReducer{key: seal(key)}
}

// sealed keeps a value out of formatted and encoded output, also when its
// holder is an unexported field, where fmt ignores formatting methods. One
// pointer is not enough: fmt follows it for a verb that does not fit, such as
// %s. It never follows a pointer to a pointer.
type sealed[T any] struct {
	value **T
}

func seal[T any](v *T) sealed[T] { return sealed[T]{&v} }

func (s sealed[T]) open() *T {
	if s.value == nil {
		return nil
	}
	return *s.value
}

// ReducedConfigMap is one ConfigMap without its values. It is immutable and
// opaque: formatting or serializing it shows neither key names nor digests.
// The zero value is not valid.
type ReducedConfigMap struct {
	content sealed[reducedConfigMap]
}

type reducedConfigMap struct {
	reducer   *digestKey
	namespace string
	name      string
	// unread: only the ConfigMap's existence is known.
	unread    bool
	immutable bool
	keys      []reducedKey
}

type reducedKey struct {
	name    string
	storage ConfigMapStorage
	empty   bool
	// ambiguous: the key is in data and in binaryData. The API server rejects
	// that, and nothing says which value would count.
	ambiguous bool
	exact     digest
	// loose holds a digest per entry of formattings. It is set for data only.
	loose [len(formattings)]digest
}

// Reduce returns cm without its values. It does not modify or retain cm.
func (r *ConfigMapReducer) Reduce(cm *corev1.ConfigMap) ReducedConfigMap {
	out := r.identify(cm.Namespace, cm.Name)
	out.immutable = cm.Immutable != nil && *cm.Immutable
	out.keys = make([]reducedKey, 0, len(cm.Data)+len(cm.BinaryData))
	for name, value := range cm.Data {
		_, twice := cm.BinaryData[name]
		out.keys = append(out.keys, r.text(name, value, twice))
	}
	for name, value := range cm.BinaryData {
		if _, twice := cm.Data[name]; !twice {
			out.keys = append(out.keys, reducedKey{name: strings.Clone(name), storage: StorageBinaryData,
				empty: len(value) == 0, exact: r.digest(value)})
		}
	}
	return ReducedConfigMap{seal(out)}
}

// Unread returns a ConfigMap that is known to exist but whose contents could
// not be read. Leaving it out instead would make it look missing.
func (r *ConfigMapReducer) Unread(namespace, name string) ReducedConfigMap {
	out := r.identify(namespace, name)
	out.unread = true
	return ReducedConfigMap{seal(out)}
}

// identify clones the names: a decoder may cut them out of a buffer that also
// holds the values.
func (r *ConfigMapReducer) identify(namespace, name string) *reducedConfigMap {
	return &reducedConfigMap{reducer: r.key.open(), namespace: strings.Clone(namespace), name: strings.Clone(name)}
}

func (r *ConfigMapReducer) text(name, value string, ambiguous bool) reducedKey {
	k := reducedKey{name: strings.Clone(name), storage: StorageData, empty: value == "", ambiguous: ambiguous}
	k.exact = r.digest([]byte(value))
	for i, f := range formattings {
		k.loose[i] = k.exact
		if loose := f.remove(value); loose != value {
			k.loose[i] = r.digest([]byte(loose))
		}
	}
	return k
}

func (r *ConfigMapReducer) digest(value []byte) (d digest) {
	mac := hmac.New(sha256.New, r.key.open()[:])
	mac.Write(value)
	mac.Sum(d[:0])
	return d
}

// formattings are the text differences that can be named without
// interpreting a value: two different texts that are equal after remove
// differ in nothing else. The first that applies is reported.
var formattings = [...]struct {
	formatting ConfigMapFormatting
	remove     func(string) string
}{
	{FormattingLineEndings, unixLineEndings},
	{FormattingFinalNewline, trimFinalNewlines},
	{FormattingTrailingWhitespace, trimTrailingWhitespace},
	{FormattingMixed, func(s string) string {
		return trimFinalNewlines(trimTrailingWhitespace(unixLineEndings(s)))
	}},
}

func unixLineEndings(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

func trimFinalNewlines(s string) string {
	for strings.HasSuffix(s, "\n") {
		s = strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
	}
	return s
}

// trimTrailingWhitespace removes spaces and tabs before each line ending and
// at the end of the text. It keeps the line endings.
func trimTrailingWhitespace(s string) string {
	if !strings.ContainsAny(s, " \t") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for line := range strings.Lines(s) {
		body, ending := line, ""
		for _, e := range []string{"\r\n", "\n"} {
			if cut, ok := strings.CutSuffix(line, e); ok {
				body, ending = cut, e
				break
			}
		}
		b.WriteString(strings.TrimRight(body, " \t"))
		b.WriteString(ending)
	}
	return b.String()
}
