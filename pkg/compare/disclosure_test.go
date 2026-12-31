package compare

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// plant puts a synthetic secret in every place that can hold one. suffix
// makes the two sides differ or not.
func plant(suffix string) func(*appsv1.Deployment) {
	canary := func(place string) string { return "CANARY-" + place + "-" + suffix }
	return func(d *appsv1.Deployment) {
		d.Annotations = map[string]string{corev1.LastAppliedConfigAnnotation: canary("applied"), "note": canary("annotation")}
		d.Labels = map[string]string{"l": canary("label")}
		probe := httpProbe("/live?token="+canary("query"), intstr.FromInt32(80))
		probe.HTTPGet.HTTPHeaders = []corev1.HTTPHeader{{Name: "Authorization", Value: canary("header")}}
		d.Spec.Template = corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name: "app", Image: "user:" + canary("image") + "@registry.example/app",
				Command: []string{"sh", "-c", canary("command")}, Args: []string{canary("args")},
				Env: []corev1.EnvVar{
					literal("LEVEL", canary("literal")), literal("TWICE", canary("first")), literal("TWICE", canary("last")),
					literal("USE", "$("+canary("undeclared")+") $(LEVEL)"),
				},
				LivenessProbe:  probe,
				ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{canary("exec")}}}},
				Lifecycle: &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{
					Command: []string{canary("hook")}}}},
			}},
			Volumes: []corev1.Volume{
				{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/" + canary("hostpath")}}},
				{Name: "csi", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "d",
					VolumeAttributes: map[string]string{"k": canary("csi")}}}},
			},
		}}
		d.Status.Conditions = []appsv1.DeploymentCondition{{Type: "X", Message: canary("message"), Reason: canary("reason")}}
	}
}

// reachable visits every string in v, through pointers too.
func reachable(v reflect.Value, visit func(string)) {
	switch v.Kind() {
	case reflect.String:
		visit(v.String())
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			reachable(v.Elem(), visit)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			reachable(v.Field(i), visit)
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			reachable(v.Index(i), visit)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			reachable(k, visit)
			reachable(v.MapIndex(k), visit)
		}
	}
}

func TestProtectedValuesNeverLeaveTheEngine(t *testing.T) {
	var logged bytes.Buffer
	output, logger := log.Writer(), slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger); log.SetOutput(output) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	log.SetOutput(&logged)

	const same, other = "same", "other"
	for _, target := range []string{same, other} {
		ref, tgt := deployment("dev", "api", plant(same)), deployment("qe", "api", plant(target))
		orphan := deployment("dev", "orphan", plant(same))
		snap := snapshot("c1", []any{ref, tgt, orphan})
		req := Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)}
		result := mustCompare(t, req)

		w := result.Workloads[0]
		var got []FieldID
		for _, d := range w.Differences {
			got = append(got, d.Field)
			if d.Reference != (Value{State: ValueProtected}) || d.Target != (Value{State: ValueProtected}) {
				t.Errorf("%s shows %+v and %+v", d.Field, d.Reference, d.Target)
			}
		}
		want := map[string][]FieldID{other: {FieldImageReference, FieldContainerCommand, FieldContainerArgs, FieldProbeHTTPQuery,
			FieldProbeHTTPHeaderValue, FieldProbeExecCommand, FieldEnvValue, FieldEnvDuplicates, FieldEnvValue, FieldVolumeDetails, FieldVolumeDetails}}[target]
		if !slices.Equal(got, want) {
			t.Errorf("target %q: differences = %v, want %v: equal-looking hidden values must stay different", target, got, want)
		}

		data, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		outputs := map[string]string{"JSON": string(data), "format": fmt.Sprintf("%v %+v %#v", result, *result, *result)}
		reachable(reflect.ValueOf(result), func(s string) { outputs["structure"] += s + "\n" })
		for name, bad := range map[string]Request{
			"cluster": {Reference: req.Reference, Target: side("c9", "qe", snap)}, "policy": {Reference: req.Reference, Target: req.Target, Policy: "x"},
		} {
			if _, err := Compare(bad); err == nil {
				t.Errorf("%s: no error", name)
			} else {
				outputs["error "+name] = err.Error()
			}
		}
		outputs["log"] = logged.String()

		var planted []string
		for _, o := range []*appsv1.Deployment{ref, tgt} {
			reachable(reflect.ValueOf(o), func(s string) {
				if strings.Contains(s, "CANARY") {
					planted = append(planted, s)
				}
			})
		}
		if len(planted) < 30 {
			t.Fatalf("only %d canaries planted", len(planted))
		}
		for where, text := range outputs {
			if strings.Contains(text, "CANARY") {
				t.Errorf("%s contains a canary", where)
			}
			for _, s := range planted {
				sum := sha256.Sum256([]byte(s))
				if strings.Contains(text, hex.EncodeToString(sum[:])[:12]) || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte(s))) {
					t.Errorf("%s contains a digest or encoding of %q", where, s)
				}
			}
		}
	}
	if logged.Len() > 0 {
		t.Errorf("the engine logged %q", logged.String())
	}
}

// Kubernetes does not validate these fields, so each can hold a URL with
// credentials although its ordinary values are shown.
func TestCredentialsInVisibleFieldsAreConcealed(t *testing.T) {
	fields := []struct {
		name  string
		field FieldID
		set   func(*corev1.Container, string)
	}{
		{"path", FieldProbeHTTPPath, func(c *corev1.Container, s string) { c.LivenessProbe = httpProbe(s, intstr.FromInt32(80)) }},
		{"HTTP host", FieldProbeHost, func(c *corev1.Container, s string) {
			c.LivenessProbe = httpProbe("/", intstr.FromInt32(80))
			c.LivenessProbe.HTTPGet.Host = s
		}},
		{"TCP host", FieldProbeHost, func(c *corev1.Container, s string) {
			c.LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Host: s}}}
		}},
		{"gRPC service", FieldProbeGRPCService, func(c *corev1.Container, s string) {
			c.LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Service: &s}}}
		}},
		{"subpath", FieldMountSubPath, func(c *corev1.Container, s string) {
			c.VolumeMounts = []corev1.VolumeMount{{Name: "v", MountPath: "/m", SubPath: s}}
		}},
		{"subpath expression", FieldMountSubPathExpr, func(c *corev1.Container, s string) {
			c.VolumeMounts = []corev1.VolumeMount{{Name: "v", MountPath: "/m", SubPathExpr: s}}
		}},
		{"mount path", FieldMountPresence, func(c *corev1.Container, s string) {
			c.VolumeMounts = []corev1.VolumeMount{{Name: "v", MountPath: s}, {Name: "v", MountPath: s + "/2"}}
		}},
	}
	secrets := []string{"http://user:CANARY@host/x", "user:CANARY@host", "/x;token=CANARY", "/x#CANARY", "/x?CANARY", "/x%3Ftoken%3dCANARY", "ftp://CANARY"}
	for _, f := range fields {
		pair := func(ref, tgt string) Workload {
			edit := func(s string) func(*appsv1.Deployment) {
				return func(d *appsv1.Deployment) { f.set(&d.Spec.Template.Spec.Containers[0], s) }
			}
			return pairOf(t, deployment("dev", "api", edit(ref)), deployment("qe", "api", edit(tgt)))
		}
		for _, secret := range secrets {
			for _, w := range []Workload{pair(secret, "plain"), pair("plain", secret), pair(secret, secret+"2")} {
				// Paths that differ only after the question mark differ in their query.
				query := f.field == FieldProbeHTTPPath && slices.Contains(fieldsOf(w), FieldProbeHTTPQuery)
				if !query && !slices.Contains(fieldsOf(w), f.field) {
					t.Errorf("%s %q: the difference is lost: %v", f.name, secret, fieldsOf(w))
				}
				reachable(reflect.ValueOf(w), func(s string) {
					if strings.Contains(s, "CANARY") {
						t.Errorf("%s %q is shown as %q", f.name, secret, s)
					}
				})
			}
			if w := pair(secret, secret); w.Configuration != ConfigurationMatch {
				t.Errorf("%s: equal values do not match", f.name)
			}
		}
		shown := false
		w := pair("/api/v1.0/health_z-1", "/other")
		reachable(reflect.ValueOf(w), func(s string) { shown = shown || s == "/api/v1.0/health_z-1" })
		if !shown {
			t.Errorf("%s: an ordinary value is not shown: %+v", f.name, w.Differences)
		}
	}
}

// No Kubernetes object can be reached from a result, whatever its content.
func TestResultHoldsNoKubernetesTypes(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		if strings.HasPrefix(typ.PkgPath(), "k8s.io/") || typ.Kind() == reflect.Interface || typ.Kind() == reflect.Func {
			t.Errorf("a result can hold %s", typ)
		}
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(typ.Elem())
		case reflect.Struct:
			if typ.PkgPath() == "time" {
				return
			}
			for i := range typ.NumField() {
				walk(typ.Field(i).Type)
			}
		}
	}
	walk(reflect.TypeFor[Result]())
}
