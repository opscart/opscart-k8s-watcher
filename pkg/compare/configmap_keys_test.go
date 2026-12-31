package compare

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestConfigMapKeys(t *testing.T) {
	data := func(s ConfigMapKeyState) ConfigMapKeySide { return ConfigMapKeySide{State: s, Storage: StorageData} }
	bin := func(s ConfigMapKeyState) ConfigMapKeySide {
		return ConfigMapKeySide{State: s, Storage: StorageBinaryData}
	}
	absent := ConfigMapKeySide{State: KeyAbsent}
	text := func(kv ...string) *corev1.ConfigMap {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return configMap("", m)
	}
	blob := func(b ...byte) *corev1.ConfigMap {
		return configMap("", nil, binary(map[string][]byte{"k": b}))
	}
	for _, tt := range []struct {
		name     string
		ref, tgt *corev1.ConfigMap
		want     []ConfigMapKey
	}{
		{"equal", text("k", "v"), text("k", "v"), nil},
		{"no keys", text(), configMap("", nil), nil},
		{"key order is not content", text("a", "1", "b", "2"), text("b", "2", "a", "1"), nil},
		{"removed key", text("k", "v", "x", "1"), text("k", "v"), []ConfigMapKey{{Name: "x", Change: KeyReferenceOnly, Reference: data(KeyNonEmpty), Target: absent}}},
		{"added key", text("k", "v"), text("k", "v", "x", "1"), []ConfigMapKey{{Name: "x", Change: KeyTargetOnly, Reference: absent, Target: data(KeyNonEmpty)}}},
		{"changed value", text("k", "v"), text("k", "w"), []ConfigMapKey{{Name: "k", Change: KeyValueChanged, Reference: data(KeyNonEmpty), Target: data(KeyNonEmpty)}}},
		{"changed credential", text("DB_PASSWORD", "hunter2"), text("DB_PASSWORD", "hunter3"),
			[]ConfigMapKey{{Name: "DB_PASSWORD", Change: KeyValueChanged, Reference: data(KeyNonEmpty), Target: data(KeyNonEmpty)}}},
		{"renamed key", text("k", "v"), text("K", "v"), []ConfigMapKey{{Name: "K", Change: KeyTargetOnly, Reference: absent, Target: data(KeyNonEmpty)},
			{Name: "k", Change: KeyReferenceOnly, Reference: data(KeyNonEmpty), Target: absent}}},
		{"both empty", text("k", ""), text("k", ""), nil},
		{"empty and missing", text("k", ""), text(), []ConfigMapKey{{Name: "k", Change: KeyReferenceOnly, Reference: data(KeyEmpty), Target: absent}}},
		{"empty and set", text("k", ""), text("k", "v"), []ConfigMapKey{{Name: "k", Change: KeyValueChanged, Reference: data(KeyEmpty), Target: data(KeyNonEmpty)}}},
		{"equal binary", blob(0, 255), blob(0, 255), nil},
		{"changed binary", blob(0, 255), blob(0, 254), []ConfigMapKey{{Name: "k", Change: KeyValueChanged, Reference: bin(KeyNonEmpty), Target: bin(KeyNonEmpty)}}},
		// Bytes that happen to look like text get no formatting label.
		{"binary line endings", blob('a', '\r', '\n'), blob('a', '\n'), []ConfigMapKey{{Name: "k", Change: KeyValueChanged, Reference: bin(KeyNonEmpty), Target: bin(KeyNonEmpty)}}},
		{"empty and missing binary", blob(), text(), []ConfigMapKey{{Name: "k", Change: KeyReferenceOnly, Reference: bin(KeyEmpty), Target: absent}}},
		{"moved", text("k", "v"), blob('v'), []ConfigMapKey{{Name: "k", Change: KeyMoved, Reference: data(KeyNonEmpty), Target: bin(KeyNonEmpty)}}},
		{"moved and changed", blob('v'), text("k", "v\n"), []ConfigMapKey{{Name: "k", Change: KeyMovedAndChanged, Reference: bin(KeyNonEmpty), Target: data(KeyNonEmpty)}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			row := pairOfConfigMaps(t, tt.ref, tt.tgt)
			status := ConfigMapUnchanged
			if tt.want != nil {
				status = ConfigMapChanged
			}
			if row.Status != status || !reflect.DeepEqual(row.Keys, tt.want) || !row.Coverage.Complete {
				t.Errorf("row = %+v, want %s with %+v", row, status, tt.want)
			}
			if *row.ReferenceKeys != len(tt.ref.Data)+len(tt.ref.BinaryData) || *row.TargetKeys != len(tt.tgt.Data)+len(tt.tgt.BinaryData) {
				t.Errorf("key counts = %d and %d", *row.ReferenceKeys, *row.TargetKeys)
			}
		})
	}
}

// Every one of these is a change. The label only says what kind.
func TestFormattingIsNamedAndStaysAChange(t *testing.T) {
	const script = "#!/bin/sh\nset -e\n"
	for _, tt := range []struct {
		name, ref, tgt string
		want           ConfigMapFormatting
	}{
		{"CRLF", script, strings.ReplaceAll(script, "\n", "\r\n"), FormattingLineEndings},
		{"one CRLF", "a\nb\nc", "a\r\nb\nc", FormattingLineEndings},
		{"final newline", "a: 1\n", "a: 1", FormattingFinalNewline},
		{"several final newlines", "a: 1\n\n\n", "a: 1", FormattingFinalNewline},
		{"final CRLF", "a: 1\r\n", "a: 1", FormattingFinalNewline},
		{"empty and a newline", "", "\n", FormattingFinalNewline},
		{"trailing spaces", "a  \nb\t\nc", "a\nb\nc", FormattingTrailingWhitespace},
		{"trailing space before CRLF", "a \r\nb", "a\r\nb", FormattingTrailingWhitespace},
		{"trailing space without newline", "a=1 ", "a=1", FormattingTrailingWhitespace},
		{"CRLF and final newline", "a\r\nb\r\n", "a\nb", FormattingMixed},
		{"everything", "a \r\nb\r\n \n", "a\nb", FormattingMixed},

		{"value", "a: 1\n", "a: 2\n", ""},
		{"value and line endings", "a: 1\r\n", "a: 2\n", ""},
		{"indentation", "a:\n  b: 1", "a:\n    b: 1", ""},
		{"leading space", "a=1", " a=1", ""},
		{"inner blank line", "a\n\nb", "a\nb", ""},
		{"inner space", "a = 1", "a=1", ""},
		{"lone carriage return", "a\rb", "a\nb", ""},
		{"final carriage return", "a\r", "a", ""},
		{"no-break space", "a\u00a0", "a", ""},
		// Structured content is not interpreted.
		{"comment", "a: 1\n# note\n", "a: 1\n", ""},
		{"YAML key order", "a: 1\nb: 2\n", "b: 2\na: 1\n", ""},
		{"YAML document order", "a: 1\n---\na: 2\n", "a: 2\n---\na: 1\n", ""},
		{"JSON spacing", `{"a":1}`, `{ "a": 1 }`, ""},
		{"JSON number", `{"a":1}`, `{"a":1.0}`, ""},
		{"invalid JSON", `{"a":`, `{"a"`, ""},
		{"XML attribute order", `<a b="1" c="2"/>`, `<a c="2" b="1"/>`, ""},
		{"boolean notation", "a: yes", "a: true", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, v := range [][2]string{{tt.ref, tt.tgt}, {tt.tgt, tt.ref}} {
				row := pairOfConfigMaps(t, configMap("", map[string]string{"k": v[0]}), configMap("", map[string]string{"k": v[1]}))
				if row.Status != ConfigMapChanged || *row.Drift != (ConfigMapKeyDrift{Changed: 1}) || row.Keys[0].Change != KeyValueChanged {
					t.Fatalf("row = %+v, want one changed value", row)
				}
				if got := row.Keys[0].Formatting; got != tt.want {
					t.Errorf("%q and %q: formatting = %q, want %q", v[0], v[1], got, tt.want)
				}
			}
		})
	}
}

func TestImmutableIsDrift(t *testing.T) {
	omitted := func(*corev1.ConfigMap) {}
	for _, tt := range []struct {
		name     string
		ref, tgt func(*corev1.ConfigMap)
		want     *ConfigMapImmutable
	}{
		{"omitted and false", omitted, immutable(false), nil},
		{"both true", immutable(true), immutable(true), nil},
		{"omitted and true", omitted, immutable(true), &ConfigMapImmutable{Target: true}},
		{"true and false", immutable(true), immutable(false), &ConfigMapImmutable{Reference: true}},
	} {
		row := pairOfConfigMaps(t, configMap("", map[string]string{"k": "v"}, tt.ref), configMap("", map[string]string{"k": "v"}, tt.tgt))
		status := ConfigMapUnchanged
		if tt.want != nil {
			status = ConfigMapChanged
		}
		if row.Status != status || !reflect.DeepEqual(row.Immutable, tt.want) || *row.Drift != (ConfigMapKeyDrift{}) {
			t.Errorf("%s: row = %+v, want %s and no changed key", tt.name, row, status)
		}
	}
}

// The API server rejects a key in both fields. If one arrives anyway, the
// rest of the ConfigMap still counts.
func TestAmbiguousKeyLeavesAGap(t *testing.T) {
	twice := func(other string) *corev1.ConfigMap {
		return configMap("", map[string]string{"k": "v", "other": other}, binary(map[string][]byte{"k": {1}}))
	}
	row := pairOfConfigMaps(t, twice("1"), twice("1"))
	gaps, coverage := []ConfigMapGap{{Key: "k", Reason: ReasonKeyInDataAndBinaryData}}, ConfigMapCoverage{Keys: 2, Compared: 1, Unavailable: 1}
	if row.Status != ConfigMapIncomplete || !reflect.DeepEqual(row.Gaps, gaps) || row.Coverage != coverage || *row.ReferenceKeys != 2 {
		t.Errorf("row = %+v", row)
	}
	row = pairOfConfigMaps(t, twice("1"), twice("2"))
	if row.Status != ConfigMapChanged || !reflect.DeepEqual(row.Gaps, gaps) || row.Coverage != coverage || *row.Drift != (ConfigMapKeyDrift{Changed: 1}) {
		t.Errorf("partly compared row = %+v", row)
	}
	row = pairOfConfigMaps(t, twice("1"), configMap("", map[string]string{"other": "1"}))
	if row.Status != ConfigMapChanged || row.Keys[0].Reference != (ConfigMapKeySide{State: KeyAmbiguous}) || !row.Coverage.Complete {
		t.Errorf("a key that only one side has = %+v", row)
	}
}
