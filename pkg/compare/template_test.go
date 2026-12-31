package compare

import (
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// podPair compares two Deployments whose templates were edited separately.
func podPair(t *testing.T, ref, tgt func(*corev1.PodSpec)) Workload {
	t.Helper()
	build := func(edit func(*corev1.PodSpec)) *appsv1.Deployment {
		return deployment("", "api", func(d *appsv1.Deployment) { d.Spec.Template = template(edit) })
	}
	return pairOf(t, build(ref), build(tgt))
}

func appPair(t *testing.T, ref, tgt func(*corev1.Container)) Workload {
	t.Helper()
	return podPair(t, app(ref), app(tgt))
}

func wantFields(t *testing.T, name string, w Workload, want ...FieldID) {
	t.Helper()
	if got := fieldsOf(w); !slices.Equal(got, want) {
		t.Errorf("%s: differences = %v, want %v (%+v)", name, got, want, w.Differences)
	}
}

func TestQuantitiesCompareNumerically(t *testing.T) {
	for _, tt := range []struct {
		name, ref, tgt string
		equal          bool
	}{
		{"cpu", "1000m", "1", true},
		{"cpu", "500m", "0.5", true},
		{"cpu", "0.1", "100m", true},
		{"memory", "1024Mi", "1Gi", true},
		{"memory", "1Gi", "1073741824", true},
		{"memory", "512Mi", "0.5Gi", true},
		{"memory", "1G", "1Gi", false},
		{"memory", "1e3", "1k", true},
		{"cpu", "1", "1001m", false},
		{"memory", "123456789012345678901234567890", "123456789012345678901234567890", true},
		{"memory", "123456789012345678901234567890", "1", false},
	} {
		set := func(v string) func(*corev1.Container) {
			return func(c *corev1.Container) { c.Resources.Requests = quantities(tt.name, v) }
		}
		w := appPair(t, set(tt.ref), set(tt.tgt))
		if got := w.Configuration == ConfigurationMatch; got != tt.equal {
			t.Errorf("%s = %s: equal is %v, want %v", tt.ref, tt.tgt, got, tt.equal)
		}
	}
}

func TestZeroQuantityIsNotAbsent(t *testing.T) {
	w := appPair(t, func(c *corev1.Container) { c.Resources.Limits = quantities("cpu", "0") }, func(*corev1.Container) {})
	wantFields(t, "zero limit", w, FieldLimitCPU)
	if d := w.Differences[0]; d.Reference != declared("0") || d.Target != absent {
		t.Errorf("difference = %+v", d)
	}
}

func TestContainerOrder(t *testing.T) {
	add := func(names ...string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) {
			for _, n := range names {
				s.Containers = append(s.Containers, corev1.Container{Name: n, Image: n})
			}
		}
	}
	w := podPair(t, add("b", "a"), add("a", "b"))
	wantFields(t, "regular containers", w)

	initial := func(names ...string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) {
			for _, n := range names {
				s.InitContainers = append(s.InitContainers, corev1.Container{Name: n, Image: n})
			}
		}
	}
	wantFields(t, "init containers", podPair(t, initial("a", "b"), initial("b", "a")), FieldPodInitOrder)
	wantFields(t, "inserted init container", podPair(t, initial("a", "b"), initial("a", "x", "b")), FieldContainerPresence)
	wantFields(t, "inserted and reordered", podPair(t, initial("a", "b"), initial("b", "x", "a")), FieldPodInitOrder, FieldContainerPresence)
}

func TestDuplicateNamesAreNotOverwritten(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*corev1.PodSpec)
		want FieldID
	}{
		{"container", func(s *corev1.PodSpec) {
			s.Containers = append(s.Containers, corev1.Container{Name: "app", Image: "other"})
		}, FieldContainerPresence},
		{"init container", func(s *corev1.PodSpec) {
			s.InitContainers = []corev1.Container{{Name: "x", Image: "a"}, {Name: "x", Image: "b"}}
		}, FieldContainerPresence},
		{"volume", func(s *corev1.PodSpec) { s.Volumes = []corev1.Volume{{Name: "x"}, {Name: "x"}} }, FieldVolumePresence},
		{"mount", app(func(c *corev1.Container) {
			c.VolumeMounts = []corev1.VolumeMount{{Name: "x", MountPath: "/x"}, {Name: "y", MountPath: "/x"}}
		}), FieldMountPresence},
	} {
		w := podPair(t, tt.edit, tt.edit)
		if w.Configuration != ConfigurationIncomplete || len(w.Unavailable) != 1 || w.Unavailable[0].Field != tt.want ||
			w.Unavailable[0].Reason != ReasonDuplicateIdentity {
			t.Errorf("%s: %s %+v", tt.name, w.Configuration, w.Unavailable)
		}
	}
	// The same name in two categories is two containers.
	both := func(image string) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) { s.InitContainers = []corev1.Container{{Name: "app", Image: image}} }
	}
	wantFields(t, "same name, two categories", podPair(t, both("a:1"), both("a:2")), FieldImageTag)
}

func TestImageReferences(t *testing.T) {
	sha := "sha256:" + digestA
	for _, tt := range []struct {
		image string
		want  imageReference
		ok    bool
	}{
		{"nginx", imageReference{repository: "nginx"}, true},
		{"nginx:1.27", imageReference{repository: "nginx", tag: "1.27"}, true},
		{"library/nginx", imageReference{repository: "library/nginx"}, true},
		{"registry:5000/app", imageReference{registry: "registry:5000", repository: "app"}, true},
		{"registry:5000/team/app:v1@" + sha, imageReference{registry: "registry:5000", repository: "team/app", tag: "v1", digest: sha}, true},
		{"localhost/app@" + sha, imageReference{registry: "localhost", repository: "app", digest: sha}, true},
		{"[::1]:5000/app:v1", imageReference{registry: "[::1]:5000", repository: "app", tag: "v1"}, true},
		{"app:5000", imageReference{repository: "app", tag: "5000"}, true},
		{"", imageReference{}, false},
		{"app@sha256:short", imageReference{}, false},
		{"user:secret@registry.example/app", imageReference{}, false},
		{"UPPER/app", imageReference{}, false},
		{"registry.example/", imageReference{}, false},
		{"app:", imageReference{}, false},
	} {
		got, ok := parseImage(tt.image)
		if ok != tt.ok || got != tt.want {
			t.Errorf("%q = %+v %v, want %+v %v", tt.image, got, ok, tt.want, tt.ok)
		}
		if !ok {
			continue
		}
		joined := got.repository
		if got.registry != "" {
			joined = got.registry + "/" + joined
		}
		if got.tag != "" {
			joined += ":" + got.tag
		}
		if got.digest != "" {
			joined += "@" + got.digest
		}
		if joined != tt.image {
			t.Errorf("%q lost something: %q", tt.image, joined)
		}
	}
}

// Which image a short reference means depends on the node, so it is never
// assumed to equal the full one.
func TestImageDefaultsAreNotAssumed(t *testing.T) {
	image := func(s string) func(*corev1.Container) { return func(c *corev1.Container) { c.Image = s } }
	wantFields(t, "tag", appPair(t, image("nginx"), image("nginx:latest")), FieldImageTag)
	wantFields(t, "registry", appPair(t, image("library/nginx:1"), image("docker.io/library/nginx:1")), FieldImageRegistry)
	wantFields(t, "all parts", appPair(t, image("a.io/x:1"), image("b.io/y:2")), FieldImageRegistry, FieldImageRepository, FieldImageTag)
	wantFields(t, "same unreadable reference", appPair(t, image("?"), image("?")))
}

func TestProbeSemantics(t *testing.T) {
	ready := func(p *corev1.Probe) func(*corev1.Container) {
		return func(c *corev1.Container) { c.ReadinessProbe = p }
	}
	number, name := httpProbe("/", intstr.FromInt32(8080)), httpProbe("/", intstr.FromString("8080"))
	w := appPair(t, ready(number), ready(name))
	wantFields(t, "port named like a number", w, FieldProbePort)
	if d := w.Differences[0]; d.Reference == d.Target {
		t.Errorf("the two ports look the same: %+v", d)
	}
	headers := func(list ...corev1.HTTPHeader) func(*corev1.Container) {
		p := httpProbe("/", intstr.FromInt32(80))
		p.HTTPGet.HTTPHeaders = list
		return ready(p)
	}
	a, b := corev1.HTTPHeader{Name: "X-A", Value: "1"}, corev1.HTTPHeader{Name: "x-b", Value: "2"}
	wantFields(t, "header order and case", appPair(t, headers(a, b), headers(corev1.HTTPHeader{Name: "X-B", Value: "2"}, a)))
	b.Name = a.Name
	wantFields(t, "order of one header's values", appPair(t, headers(a, b), headers(b, a)), FieldProbeHTTPHeaderValue)
	wantFields(t, "empty query", appPair(t, ready(httpProbe("/x?", intstr.FromInt32(80))), ready(httpProbe("/x", intstr.FromInt32(80)))),
		FieldProbeHTTPQuery)
	wantFields(t, "probe added", appPair(t, func(*corev1.Container) {}, ready(number)), FieldProbePresence)

	grpc := func(service *string) func(*corev1.Container) {
		return ready(&corev1.Probe{ProbeHandler: corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: 1, Service: service}}})
	}
	wantFields(t, "grpc default service", appPair(t, grpc(nil), grpc(ptr(""))))

	unknown := appPair(t, ready(&corev1.Probe{}), ready(&corev1.Probe{}))
	if unknown.Configuration != ConfigurationIncomplete || unknown.Unavailable[0].Reason != ReasonUnrecognized {
		t.Errorf("a handler nobody can read = %s %+v", unknown.Configuration, unknown.Unavailable)
	}
}

func TestClaimTemplatesAreReportedAsNotCompared(t *testing.T) {
	claims := func(names ...string) *appsv1.StatefulSet {
		return statefulSet("", "db", func(s *appsv1.StatefulSet) {
			for _, n := range names {
				claim := corev1.PersistentVolumeClaim{}
				claim.Name = n
				s.Spec.VolumeClaimTemplates = append(s.Spec.VolumeClaimTemplates, claim)
			}
		})
	}
	if w := pairOf(t, claims("data"), claims()); !slices.Equal(w.Coverage.Limitations, []Category{CategoryClaimTemplates}) {
		t.Errorf("limitations = %v", w.Coverage.Limitations)
	}
	if w := pairOf(t, claims(), claims()); w.Coverage.Limitations != nil {
		t.Errorf("limitations without claims = %v", w.Coverage.Limitations)
	}
}

func TestOmittedServiceAccountIsDefault(t *testing.T) {
	name := func(n string) func(*corev1.PodSpec) { return func(s *corev1.PodSpec) { s.ServiceAccountName = n } }
	wantFields(t, "default", podPair(t, name(""), name("default")))
	wantFields(t, "named", podPair(t, name(""), name("api")), FieldPodServiceAccount)
}

func TestVolumeSources(t *testing.T) {
	volume := func(v corev1.VolumeSource) func(*corev1.PodSpec) {
		return func(s *corev1.PodSpec) { s.Volumes = []corev1.Volume{{Name: "v", VolumeSource: v}} }
	}
	empty := func(size string) func(*corev1.PodSpec) {
		return volume(corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: ptr(resource.MustParse(size))}})
	}
	w := podPair(t, empty("1Gi"), empty("1024Mi"))
	wantFields(t, "equal details of another type", w)
	if w.Coverage.Limitations != nil {
		t.Errorf("limitations = %v, but the whole source is equal", w.Coverage.Limitations)
	}
	w = podPair(t, empty("1Gi"), empty("2Gi"))
	wantFields(t, "details of another type", w, FieldVolumeDetails)
	if d := w.Differences[0]; !slices.Contains(w.Coverage.Limitations, CategoryVolumeDetails) || d.Reference.Text != "" || d.Target.Text != "" {
		t.Errorf("unsupported details: %+v, limitations %v", d, w.Coverage.Limitations)
	}
	w = podPair(t, volume(corev1.VolumeSource{}), volume(corev1.VolumeSource{}))
	if w.Configuration != ConfigurationIncomplete || w.Unavailable[0].Reason != ReasonUnrecognized {
		t.Errorf("a source nobody can read = %s %+v", w.Configuration, w.Unavailable)
	}
	items := func(k ...corev1.KeyToPath) func(*corev1.PodSpec) {
		return volume(corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "s", Items: k}})
	}
	x, y := corev1.KeyToPath{Key: "x", Path: "x"}, corev1.KeyToPath{Key: "y", Path: "y"}
	wantFields(t, "item order", podPair(t, items(x, y), items(y, x)))
}
