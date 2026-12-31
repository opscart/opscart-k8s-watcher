package compare

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// sensitive puts a canary in every part of a ConfigMap that can hold one.
func sensitive(name, suffix string) *corev1.ConfigMap {
	canary := func(place string) string { return "CANARY-" + place + "-" + suffix }
	cm := configMap(name, map[string]string{
		"DB_PASSWORD": canary("password"), "url": "postgres://demo:" + canary("url") + "@db.example.test/shop",
		"application.yaml": "token: " + canary("yaml") + " \r\n", "tls.key": "-----BEGIN PRIVATE KEY-----\n" + canary("pem") + "\n",
		"broken.json": `{"secret":"` + canary("json"), "twice": canary("twice"),
	}, binary(map[string][]byte{"blob": []byte(canary("binary")), "twice": []byte(canary("twice-binary"))}))
	cm.Annotations = map[string]string{corev1.LastAppliedConfigAnnotation: canary("applied")}
	cm.Labels = map[string]string{"l": canary("label")}
	return cm
}

func TestConfigMapValuesAndDigestsNeverLeaveTheEngine(t *testing.T) {
	var logged bytes.Buffer
	output, logger := log.Writer(), slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger); log.SetOutput(output) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	log.SetOutput(&logged)

	snap := snapshot("c1", []any{namespace("dev"), namespace("qe")})
	r := NewConfigMapReducer()
	ref := read(r, side("c1", "dev", snap), []*corev1.ConfigMap{sensitive("same", "1"), sensitive("changed", "1"), sensitive("gone", "1")})
	tgt := read(r, side("c1", "qe", snap), []*corev1.ConfigMap{sensitive("same", "1"), sensitive("changed", "2")})
	req := ConfigMapRequest{Reference: ref, Target: tgt}
	result := mustCompareConfigMaps(t, ref, tgt)
	if got := result.ConfigMaps[0]; got.Name != "changed" || got.Drift.Changed != 6 {
		t.Fatalf("changed credentials are not reported: %+v", got)
	}
	foreign := read(NewConfigMapReducer(), side("c1", "qe", snap), []*corev1.ConfigMap{sensitive("same", "1")})
	_, reducerErr := CompareConfigMaps(ConfigMapRequest{Reference: ref, Target: foreign})
	_, namespaceErr := CompareConfigMaps(ConfigMapRequest{Reference: ref, Target: ConfigMapSide{Side: tgt.Side, Inventory: ref.Inventory}})
	if reducerErr == nil || namespaceErr == nil {
		t.Fatal("an invalid request passed")
	}

	outputs := map[string]string{"errors": reducerErr.Error() + namespaceErr.Error()}
	// unexported is how a caller's own struct would hold the input: fmt then
	// ignores any formatting method.
	type unexported struct {
		reducer *ConfigMapReducer
		request ConfigMapRequest
		item    ReducedConfigMap
	}
	for name, v := range map[string]any{"result": result, "request": req, "reducer": r, "reducer value": *r, "item": ref.Inventory.Items[0],
		"inventory": ref.Inventory, "embedded": unexported{r, req, ref.Inventory.Items[0]}} {
		outputs[name+" format"] = fmt.Sprintf("%v %+v %#v %s %x %d %q %t", v, v, v, v, v, v, v, v)
		req := ConfigMapRequest{Reference: ConfigMapSide{Inventory: ref.Inventory}, Target: ConfigMapSide{Inventory: tgt.Inventory}}
		if name == "request" {
			v = req
		}
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		outputs[name+" JSON"] = string(data)
	}
	reachable(reflect.ValueOf(result), func(s string) { outputs["result strings"] += s + "\n" })
	reachable(reflect.ValueOf(ref.Inventory), func(s string) { outputs["input strings"] += s + "\n" })
	outputs["log"] = logged.String()

	var hidden []string
	for _, item := range append(ref.Inventory.Items[:3:3], tgt.Inventory.Items...) {
		for _, k := range item.content.open().keys {
			hidden = append(hidden, string(k.exact[:]))
			for _, d := range k.loose {
				hidden = append(hidden, string(d[:]))
			}
		}
	}
	hidden = append(hidden, string(r.key.open()[:]))
	for where, text := range outputs {
		if strings.Contains(text, "CANARY") || strings.Contains(text, hex.EncodeToString([]byte("CANARY"))) {
			t.Errorf("%s contains a canary", where)
		}
		for _, h := range hidden {
			list := strings.Trim(fmt.Sprint([]byte(h[:8])), "[]")
			for _, form := range []string{h, hex.EncodeToString([]byte(h))[:16], base64.StdEncoding.EncodeToString([]byte(h))[:16], list, strings.ReplaceAll(list, " ", ",")} {
				if strings.Contains(text, form) {
					t.Errorf("%s contains a digest or the key", where)
				}
			}
		}
	}
	if logged.Len() > 0 {
		t.Errorf("the engine logged %q", logged.String())
	}
}

// Equal values give different digests in different comparisons, so a digest
// says nothing outside its own.
func TestDigestsDependOnTheReducer(t *testing.T) {
	cm := configMap("x", map[string]string{"k": "v"})
	first, second := NewConfigMapReducer(), NewConfigMapReducer()
	a, b, c := first.Reduce(cm).content.open(), first.Reduce(cm).content.open(), second.Reduce(cm).content.open()
	if *first.key.open() == (digestKey{}) || a.keys[0].exact != b.keys[0].exact || a.keys[0].exact == c.keys[0].exact {
		t.Error("digests do not follow the key")
	}
}

// Neither a result nor a reduced ConfigMap can hold on to the object it was
// made from.
func TestConfigMapTypesHoldNoKubernetesObject(t *testing.T) {
	object := reflect.TypeFor[runtime.Object]()
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		if seen[typ] || typ.PkgPath() == "time" {
			return
		}
		seen[typ] = true
		if strings.HasPrefix(typ.PkgPath(), "k8s.io/") || typ.Implements(object) || typ.Kind() == reflect.Interface || typ.Kind() == reflect.Func {
			t.Errorf("%s can be held", typ)
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(typ.Elem())
		case reflect.Struct:
			for i := range typ.NumField() {
				walk(typ.Field(i).Type)
			}
		}
	}
	walk(reflect.TypeFor[ConfigMapResult]())
	walk(reflect.TypeFor[ConfigMapInventory]())
}

// This fails when a Kubernetes API upgrade adds a field nobody decided about.
func TestEveryConfigMapFieldIsDecided(t *testing.T) {
	decided := map[string]string{"TypeMeta": "identity", "ObjectMeta": "name, namespace, or not compared",
		"Immutable": "compared", "Data": "compared", "BinaryData": "compared"}
	typ := reflect.TypeFor[corev1.ConfigMap]()
	for i := range typ.NumField() {
		if decided[typ.Field(i).Name] == "" {
			t.Errorf("ConfigMap.%s is neither compared nor excluded", typ.Field(i).Name)
		}
	}
}

func TestConfigMapPolicyDocumentIsComplete(t *testing.T) {
	doc, err := os.ReadFile("../../docs/ConfigMap-Comparison.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []any{
		ConfigMapUnchanged, ConfigMapChanged, ConfigMapReferenceOnly, ConfigMapTargetOnly, ConfigMapIncomplete, ConfigMapNotComparable,
		ConfigMapReadComplete, ConfigMapReadPartial, ConfigMapReadUnavailable, FailureReadLimit,
		KeyReferenceOnly, KeyTargetOnly, KeyValueChanged, KeyMoved, KeyMovedAndChanged,
		KeyAbsent, KeyEmpty, KeyNonEmpty, KeyAmbiguous,
		FormattingLineEndings, FormattingFinalNewline, FormattingTrailingWhitespace, FormattingMixed,
		ReasonReferenceReadPartial, ReasonTargetReadPartial, ReasonReferenceReadUnavailable, ReasonTargetReadUnavailable,
		ReasonReferenceContentsNotRead, ReasonTargetContentsNotRead, ReasonKeyInDataAndBinaryData, ReasonDuplicateIdentity,
		ReasonReferenceNamespaceNotFound, ReasonTargetNamespaceNotFound, ReasonReferenceNamespaceUnverified, ReasonTargetNamespaceUnverified,
		CategoryGeneratedMetadata, CategoryLabels, rootCAConfigMap,
	} {
		if !strings.Contains(string(doc), fmt.Sprintf("`%s`", id)) {
			t.Errorf("%s is not documented", id)
		}
	}
	if !strings.Contains(string(doc), "Policy version: `"+string(CurrentConfigMapPolicy)+"`") {
		t.Error("the document is for another policy version")
	}
}
