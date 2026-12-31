package compare

import (
	"fmt"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// drift is one independent way a paired workload differs in the namespace
// fixture. They are the cases a comparison laboratory should reproduce.
type drift struct {
	name string
	edit func(*appsv1.Deployment)
	want FieldID
}

var drifts = []drift{
	{"image-tag", inApp(func(c *corev1.Container) { c.Image = "registry.example/shop/api:2.1.0" }), FieldImageTag},
	{"replicas", func(d *appsv1.Deployment) { d.Spec.Replicas = ptr(int32(5)) }, FieldScalingReplicas},
	{"request", inApp(func(c *corev1.Container) { c.Resources.Requests["cpu"] = quantities("cpu", "750m")["cpu"] }), FieldRequestCPU},
	{"missing-limit", inApp(func(c *corev1.Container) { delete(c.Resources.Limits, "memory") }), FieldLimitMemory},
	{"probe", inApp(func(c *corev1.Container) { c.ReadinessProbe.HTTPGet.Path = "/healthz" }), FieldProbeHTTPPath},
	{"env-literal", inApp(func(c *corev1.Container) { c.Env[0].Value = "https://other.example" }), FieldEnvValue},
	{"configmap", inApp(func(c *corev1.Container) { c.EnvFrom[0].ConfigMapRef.Name = "shop-qe" }), FieldEnvFromSource},
	{"secret", inApp(func(c *corev1.Container) { c.Env[1].ValueFrom.SecretKeyRef.Name = "db-qe" }), FieldEnvSecretName},
	{"strategy", func(d *appsv1.Deployment) {
		d.Spec.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
	}, FieldStrategyType},
	{"init-image", func(d *appsv1.Deployment) { d.Spec.Template.Spec.InitContainers[0].Image = "shop/migrate:8" }, FieldImageTag},
}

func inApp(edit func(*corev1.Container)) func(*appsv1.Deployment) {
	return func(d *appsv1.Deployment) { edit(&d.Spec.Template.Spec.Containers[0]) }
}

// serviceTemplate is a typical application. In the second notation every
// equivalent value is written differently and every independent list is in
// another order.
func serviceTemplate(second bool) corev1.PodTemplateSpec {
	app := corev1.Container{
		Name: "app", Image: "registry.example/shop/api:2.0.0", ImagePullPolicy: corev1.PullIfNotPresent,
		Resources: corev1.ResourceRequirements{
			Requests: quantities("cpu", "500m", "memory", "512Mi"), Limits: quantities("cpu", "1000m", "memory", "1024Mi")},
		ReadinessProbe: httpProbe("/ready", intstr.FromString("http")),
		Env: []corev1.EnvVar{literal("API_URL", "https://api.example"), fromSecret("DB_PASSWORD", "db", "password"),
			literal("LOG_LEVEL", "info")},
		EnvFrom:      []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "shop"}}}},
		VolumeMounts: []corev1.VolumeMount{{Name: "tmp", MountPath: "/tmp"}, {Name: "tls", MountPath: "/tls", ReadOnly: true}},
	}
	spec := corev1.PodSpec{
		RestartPolicy:  corev1.RestartPolicyAlways,
		InitContainers: []corev1.Container{{Name: "migrate", Image: "shop/migrate:7"}},
		Containers:     []corev1.Container{app, {Name: "metrics", Image: "shop/metrics:3"}},
		Volumes: []corev1.Volume{{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "tls"}}}},
	}
	if second {
		c := &spec.Containers[0]
		c.Resources.Requests = quantities("cpu", "0.5", "memory", "0.5Gi")
		c.Resources.Limits = quantities("cpu", "1", "memory", "1073741824")
		slices.Reverse(c.Env)
		slices.Reverse(c.VolumeMounts)
		slices.Reverse(spec.Containers)
		slices.Reverse(spec.Volumes)
	}
	return corev1.PodTemplateSpec{Spec: spec}
}

// namespaceFixture returns 30 workloads for each of two namespaces: 18 that
// match in different notations, one pair per drift, and two on each side
// that the other does not have.
func namespaceFixture(ref, tgt string) []any {
	service := func(namespace, name string, second bool) *appsv1.Deployment {
		return deployment(namespace, name, func(d *appsv1.Deployment) { d.Spec.Template = serviceTemplate(second) })
	}
	var out []any
	for i := range 18 {
		name := fmt.Sprintf("match-%02d", i)
		switch i % 3 {
		case 0:
			out = append(out, service(ref, name, false), service(tgt, name, true))
		case 1:
			for _, side := range []string{ref, tgt} {
				out = append(out, statefulSet(side, name, func(s *appsv1.StatefulSet) { s.Spec.Template = serviceTemplate(side == tgt) }))
			}
		case 2:
			for _, side := range []string{ref, tgt} {
				out = append(out, daemonSet(side, name, func(d *appsv1.DaemonSet) { d.Spec.Template = serviceTemplate(side == tgt) }))
			}
		}
	}
	for _, d := range drifts {
		changed := service(tgt, "drift-"+d.name, false)
		d.edit(changed)
		settle(changed)
		out = append(out, service(ref, "drift-"+d.name, false), changed)
	}
	return append(out,
		service(ref, "old-api", false), statefulSet(ref, "old-db"),
		service(tgt, "new-api", false), daemonSet(tgt, "new-agent"))
}

func TestThirtyWorkloadsPerNamespace(t *testing.T) {
	snap := snapshot("c1", namespaceFixture("dev", "qe"))
	result := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)})

	want := Summary{Total: 32, Paired: 28, ReferenceOnly: 2, TargetOnly: 2, Match: 18, Different: 10}
	if result.Summary != want || len(result.Workloads) != 32 {
		t.Fatalf("summary = %+v with %d rows, want %+v", result.Summary, len(result.Workloads), want)
	}
	rows := map[string]Workload{}
	for _, w := range result.Workloads {
		rows[w.Name] = w
	}
	for _, d := range drifts {
		w := rows["drift-"+d.name]
		wantFields(t, d.name, w, d.want)
		if !w.Coverage.Complete || w.Health.Status != HealthSame {
			t.Errorf("%s: coverage %+v, health %s", d.name, w.Coverage, w.Health.Status)
		}
	}
	if at := rows["drift-init-image"].Differences[0].Location; at != (Location{ContainerType: ContainerInit, Container: "migrate"}) {
		t.Errorf("init image difference is at %+v", at)
	}
	for name, p := range map[string]Pairing{"old-api": PairingReferenceOnly, "old-db": PairingReferenceOnly,
		"new-api": PairingTargetOnly, "new-agent": PairingTargetOnly} {
		if w := rows[name]; w.Pairing != p || w.Configuration != ConfigurationNotComparable || w.Coverage.Applicable != 0 {
			t.Errorf("%s = %s %s %+v", name, w.Pairing, w.Configuration, w.Coverage)
		}
	}
}
