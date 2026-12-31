package compare

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// manyDifferences is one pair that differs in every group of fields, with
// several items in each unordered list.
func manyDifferences() []any {
	full := func(d *appsv1.Deployment) { d.Spec.Template = fullTemplate() }
	reference, changed := deployment("dev", "api", full), deployment("qe", "api", full)
	spec := &changed.Spec.Template.Spec
	spec.ServiceAccountName = "other"
	spec.InitContainers = append(spec.InitContainers, corev1.Container{Name: "late", Image: "x"})
	spec.Volumes[0].ConfigMap.Name, spec.Volumes[3].HostPath.Path = "x", "/x"
	c := &spec.Containers[0]
	c.Image, c.EnvFrom[0].ConfigMapRef.Name, c.VolumeMounts[0].Name = "other.example/shop/web:2", "x", "x"
	c.Resources.Requests = quantities("cpu", "1", "example.com/a", "1", "example.com/b", "1", "example.com/c", "1")
	c.LivenessProbe.HTTPGet.HTTPHeaders[0].Value, c.LivenessProbe.HTTPGet.HTTPHeaders[1].Value = "x", "x"
	c.Env[0].Value, c.Env[1].ValueFrom.ConfigMapKeyRef.Name, c.Env[2].ValueFrom.SecretKeyRef.Name = "x", "x", "x"
	r := &reference.Spec.Template.Spec.Containers[0]
	for _, name := range []string{"URL1", "URL2", "URL3", "URL4"} {
		use := literal(name, "$(HOST)")
		r.Env, c.Env = append(r.Env, use), append([]corev1.EnvVar{use}, c.Env...)
	}
	return []any{reference, changed, hpa("dev", "apps/v1", "Deployment", "api")}
}

func encode(t *testing.T, r *Result) []byte {
	t.Helper()
	for i := range r.Evidence { // the only clock readings in a result
		r.Evidence[i].Reference.Since, r.Evidence[i].Target.Since = time.Time{}, time.Time{}
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOutputDoesNotDependOnInputOrder(t *testing.T) {
	objects := append(namespaceFixture("dev", "qe"), manyDifferences()...)
	var want []byte
	for seed := range uint64(40) {
		random := rand.New(rand.NewPCG(seed, 1))
		random.Shuffle(len(objects), func(i, j int) { objects[i], objects[j] = objects[j], objects[i] })
		snap := snapshot("c1", objects)
		r := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)})
		got := encode(t, r)
		if want == nil {
			want = got
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("seed %d changed the output:\n%s\n%s", seed, got, want)
		}
	}
}

func TestSnapshotObjectsAreNeverModified(t *testing.T) {
	objects := append(namespaceFixture("dev", "qe"), manyDifferences()...)
	before := make([]runtime.Object, len(objects))
	for i, o := range objects {
		before[i] = o.(runtime.Object).DeepCopyObject()
	}
	snap := snapshot("c1", objects)
	req := Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)}
	var wg sync.WaitGroup
	results := make([]*Result, 8)
	for i := range results {
		wg.Go(func() { results[i], _ = Compare(req) })
	}
	wg.Wait()
	for i, r := range results {
		if !reflect.DeepEqual(r, results[0]) {
			t.Errorf("concurrent result %d differs", i)
		}
	}
	for i, o := range objects {
		// Not a semantic comparison: reading a Quantity in place would already
		// fill its cache.
		if !reflect.DeepEqual(o, before[i]) {
			t.Errorf("object %d was modified", i)
		}
	}
}

// Quantities too large for an integer use shared big numbers.
func TestLargeQuantitiesAreReadConcurrently(t *testing.T) {
	big := inApp(func(c *corev1.Container) {
		c.Resources.Requests = quantities("memory", "123456789012345678901234567890")
	})
	tgt := deployment("qe", "api", big, inApp(func(c *corev1.Container) {
		c.Resources.Requests = quantities("memory", "123456789012345678901234567891")
	}))
	snap := snapshot("c1", []any{deployment("dev", "api", big), tgt})
	req := Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if r, err := Compare(req); err != nil || r.Summary.Different != 1 {
				t.Errorf("result %+v, error %v", r, err)
			}
		})
	}
	wg.Wait()
}
