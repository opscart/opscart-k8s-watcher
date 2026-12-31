package compare

import (
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// fieldCase changes one thing in a workload that uses every compared field.
// It must produce exactly the wanted differences: a missing one is a false
// match, and an extra one inflates the count.
type fieldCase struct {
	name string
	edit func(*corev1.PodSpec)
	want []FieldID
}

var (
	appContainer = Location{ContainerType: ContainerRegular, Container: "app"}
	podCases     = []fieldCase{
		{"service account", func(s *corev1.PodSpec) { s.ServiceAccountName = "other" }, []FieldID{FieldPodServiceAccount}},
		{"automount unset", func(s *corev1.PodSpec) { s.AutomountServiceAccountToken = nil }, []FieldID{FieldPodAutomountToken}},
		{"pod restart policy", func(s *corev1.PodSpec) { s.RestartPolicy = corev1.RestartPolicyNever }, []FieldID{FieldPodRestartPolicy}},
		{"init order", func(s *corev1.PodSpec) { slices.Reverse(s.InitContainers) }, []FieldID{FieldPodInitOrder}},

		{"container removed", func(s *corev1.PodSpec) { s.Containers = s.Containers[1:] }, []FieldID{FieldContainerPresence}},
		{"init container removed", func(s *corev1.PodSpec) { s.InitContainers = s.InitContainers[1:] }, []FieldID{FieldContainerPresence}},
		{"container renamed", func(s *corev1.PodSpec) { s.Containers[1].Name = "logs" }, []FieldID{FieldContainerPresence, FieldContainerPresence}},
		{"init becomes sidecar", func(s *corev1.PodSpec) { s.InitContainers[1].RestartPolicy = ptr(corev1.ContainerRestartPolicyAlways) }, []FieldID{FieldContainerType}},
		{"sidecar becomes regular", func(s *corev1.PodSpec) {
			s.Containers = append(s.Containers, s.InitContainers[2])
			s.InitContainers = s.InitContainers[:2]
		}, []FieldID{FieldContainerType}},
		{"container restart policy", func(s *corev1.PodSpec) { s.Containers[1].RestartPolicy = nil }, []FieldID{FieldContainerRestartPolicy}},
		{"command", app(func(c *corev1.Container) { c.Command = []string{"run"} }), []FieldID{FieldContainerCommand}},
		{"argument order", app(func(c *corev1.Container) { slices.Reverse(c.Args) }), []FieldID{FieldContainerArgs}},

		{"image tag", app(func(c *corev1.Container) { c.Image = "registry.example:5000/shop/api:1.5.0@sha256:" + digestA }), []FieldID{FieldImageTag}},
		{"image digest", app(func(c *corev1.Container) { c.Image = "registry.example:5000/shop/api:1.4.0@sha256:" + digestB }), []FieldID{FieldImageDigest}},
		{"image repository", app(func(c *corev1.Container) { c.Image = "registry.example:5000/shop/web:1.4.0@sha256:" + digestA }), []FieldID{FieldImageRepository}},
		{"image registry port", app(func(c *corev1.Container) { c.Image = "registry.example:5001/shop/api:1.4.0@sha256:" + digestA }), []FieldID{FieldImageRegistry}},
		{"image unreadable", app(func(c *corev1.Container) { c.Image = "not an image" }), []FieldID{FieldImageReference}},
		{"init image", func(s *corev1.PodSpec) { s.InitContainers[0].Image = "shop/migrate:2" }, []FieldID{FieldImageTag}},
		{"pull policy", app(func(c *corev1.Container) { c.ImagePullPolicy = corev1.PullAlways }), []FieldID{FieldImagePullPolicy}},

		{"cpu request", request("cpu", "300m"), []FieldID{FieldRequestCPU}},
		{"memory request", request("memory", "300Mi"), []FieldID{FieldRequestMemory}},
		{"storage request", request("ephemeral-storage", "3Gi"), []FieldID{FieldRequestEphemeral}},
		{"extended request", request("example.com/gpu", "2"), []FieldID{FieldRequestOther}},
		{"another extended request", request("example.com/fpga", "1"), []FieldID{FieldRequestOther}},
		{"cpu limit removed", app(func(c *corev1.Container) { delete(c.Resources.Limits, "cpu") }), []FieldID{FieldLimitCPU}},
		{"memory limit zero", app(func(c *corev1.Container) { c.Resources.Limits["memory"] = resource.MustParse("0") }), []FieldID{FieldLimitMemory}},
		{"storage limit", app(func(c *corev1.Container) { c.Resources.Limits["ephemeral-storage"] = resource.MustParse("1") }), []FieldID{FieldLimitEphemeral}},
		{"extended limit", app(func(c *corev1.Container) { delete(c.Resources.Limits, "example.com/gpu") }), []FieldID{FieldLimitOther}},

		{"probe removed", app(func(c *corev1.Container) { c.LivenessProbe = nil }), []FieldID{FieldProbePresence}},
		{"probe type", app(func(c *corev1.Container) {
			c.LivenessProbe.ProbeHandler = corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(1)}}
		}), []FieldID{FieldProbeHandler}},
		{"probe path", httpGet(func(h *corev1.HTTPGetAction) { h.Path = "/healthz?key=a" }), []FieldID{FieldProbeHTTPPath}},
		{"probe query", httpGet(func(h *corev1.HTTPGetAction) { h.Path = "/live?key=b" }), []FieldID{FieldProbeHTTPQuery}},
		{"probe port", httpGet(func(h *corev1.HTTPGetAction) { h.Port = intstr.FromInt32(80) }), []FieldID{FieldProbePort}},
		{"probe scheme", httpGet(func(h *corev1.HTTPGetAction) { h.Scheme = corev1.URISchemeHTTPS }), []FieldID{FieldProbeHTTPScheme}},
		{"probe host", httpGet(func(h *corev1.HTTPGetAction) { h.Host = "" }), []FieldID{FieldProbeHost}},
		{"probe header removed", httpGet(func(h *corev1.HTTPGetAction) { h.HTTPHeaders = h.HTTPHeaders[:1] }), []FieldID{FieldProbeHTTPHeader}},
		{"probe header value", httpGet(func(h *corev1.HTTPGetAction) { h.HTTPHeaders[0].Value = "b" }), []FieldID{FieldProbeHTTPHeaderValue}},
		{"probe command order", app(func(c *corev1.Container) { slices.Reverse(c.ReadinessProbe.Exec.Command) }), []FieldID{FieldProbeExecCommand}},
		{"probe grpc service", app(func(c *corev1.Container) { c.StartupProbe.GRPC.Service = nil }), []FieldID{FieldProbeGRPCService}},
		{"probe grpc port", app(func(c *corev1.Container) { c.StartupProbe.GRPC.Port = 1 }), []FieldID{FieldProbePort}},
		{"probe delay", app(func(c *corev1.Container) { c.LivenessProbe.InitialDelaySeconds = 0 }), []FieldID{FieldProbeInitialDelay}},
		{"probe period", app(func(c *corev1.Container) { c.LivenessProbe.PeriodSeconds = 11 }), []FieldID{FieldProbePeriod}},
		{"probe timeout", app(func(c *corev1.Container) { c.ReadinessProbe.TimeoutSeconds = 2 }), []FieldID{FieldProbeTimeout}},
		{"probe success", app(func(c *corev1.Container) { c.ReadinessProbe.SuccessThreshold = 2 }), []FieldID{FieldProbeSuccessThreshold}},
		{"probe failure", app(func(c *corev1.Container) { c.StartupProbe.FailureThreshold = 2 }), []FieldID{FieldProbeFailureThreshold}},
		{"probe grace", app(func(c *corev1.Container) { c.LivenessProbe.TerminationGracePeriodSeconds = nil }), []FieldID{FieldProbeTerminationGrace}},

		{"env removed", app(func(c *corev1.Container) { c.Env = c.Env[1:] }), []FieldID{FieldEnvPresence}},
		{"env literal", env(0, func(v *corev1.EnvVar) { v.Value = "debug" }), []FieldID{FieldEnvValue}},
		{"env literal emptied", env(0, func(v *corev1.EnvVar) { v.Value = "" }), []FieldID{FieldEnvValue}},
		{"env source", env(2, func(v *corev1.EnvVar) { v.Value, v.ValueFrom = "x", nil }), []FieldID{FieldEnvSource}},
		{"env configmap", env(1, func(v *corev1.EnvVar) { v.ValueFrom.ConfigMapKeyRef.Name = "x" }), []FieldID{FieldEnvConfigMapName}},
		{"env configmap key", env(1, func(v *corev1.EnvVar) { v.ValueFrom.ConfigMapKeyRef.Key = "x" }), []FieldID{FieldEnvConfigMapKey}},
		{"env configmap optional", env(1, func(v *corev1.EnvVar) { v.ValueFrom.ConfigMapKeyRef.Optional = ptr(true) }), []FieldID{FieldEnvOptional}},
		{"env secret", env(2, func(v *corev1.EnvVar) { v.ValueFrom.SecretKeyRef.Name = "x" }), []FieldID{FieldEnvSecretName}},
		{"env secret key", env(2, func(v *corev1.EnvVar) { v.ValueFrom.SecretKeyRef.Key = "x" }), []FieldID{FieldEnvSecretKey}},
		{"env secret optional", env(2, func(v *corev1.EnvVar) { v.ValueFrom.SecretKeyRef.Optional = ptr(true) }), []FieldID{FieldEnvOptional}},
		{"env field path", env(3, func(v *corev1.EnvVar) { v.ValueFrom.FieldRef.FieldPath = "metadata.name" }), []FieldID{FieldEnvFieldPath}},
		{"env field version", env(3, func(v *corev1.EnvVar) { v.ValueFrom.FieldRef.APIVersion = "v2" }), []FieldID{FieldEnvFieldAPIVersion}},
		{"env resource container", env(4, func(v *corev1.EnvVar) { v.ValueFrom.ResourceFieldRef.ContainerName = "log" }), []FieldID{FieldEnvResourceContainer}},
		{"env resource", env(4, func(v *corev1.EnvVar) { v.ValueFrom.ResourceFieldRef.Resource = "limits.cpu" }), []FieldID{FieldEnvResourceName}},
		{"env divisor", env(4, func(v *corev1.EnvVar) { v.ValueFrom.ResourceFieldRef.Divisor = resource.MustParse("1M") }), []FieldID{FieldEnvResourceDivisor}},
		{"env order", app(func(c *corev1.Container) { c.Env[5], c.Env[6] = c.Env[6], c.Env[5] }), []FieldID{FieldEnvOrder}},
		{"env duplicates", app(func(c *corev1.Container) { c.Env = append(c.Env, literal("LOG_LEVEL", "debug")) }), []FieldID{FieldEnvDuplicates}},

		{"envFrom renamed", app(func(c *corev1.Container) { c.EnvFrom[0].ConfigMapRef.Name = "x" }), []FieldID{FieldEnvFromSource}},
		{"envFrom removed", app(func(c *corev1.Container) { c.EnvFrom = c.EnvFrom[:1] }), []FieldID{FieldEnvFromSource}},
		{"envFrom prefix", app(func(c *corev1.Container) { c.EnvFrom[1].Prefix = "" }), []FieldID{FieldEnvFromSource}},
		{"envFrom optional", app(func(c *corev1.Container) { c.EnvFrom[1].SecretRef.Optional = ptr(true) }), []FieldID{FieldEnvFromOptional}},
		{"envFrom order", app(func(c *corev1.Container) { slices.Reverse(c.EnvFrom) }), []FieldID{FieldEnvFromOrder}},

		{"volume removed", func(s *corev1.PodSpec) { s.Volumes = s.Volumes[1:] }, []FieldID{FieldVolumePresence}},
		{"volume source", func(s *corev1.PodSpec) {
			s.Volumes[2].VolumeSource = corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}
		}, []FieldID{FieldVolumeSource}},
		{"volume configmap", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.Name = "x" }, []FieldID{FieldVolumeConfigMapName}},
		{"volume secret", func(s *corev1.PodSpec) { s.Volumes[1].Secret.SecretName = "x" }, []FieldID{FieldVolumeSecretName}},
		{"volume optional", func(s *corev1.PodSpec) { s.Volumes[1].Secret.Optional = ptr(true) }, []FieldID{FieldVolumeOptional}},
		{"volume mode", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.DefaultMode = ptr(int32(0o600)) }, []FieldID{FieldVolumeDefaultMode}},
		{"volume all keys", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.Items = nil }, []FieldID{FieldVolumeSelection}},
		{"volume item removed", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.Items = s.Volumes[0].ConfigMap.Items[1:] }, []FieldID{FieldVolumeItemPresence}},
		{"volume item key", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.Items[0].Key = "x" }, []FieldID{FieldVolumeItemKey}},
		{"volume item mode", func(s *corev1.PodSpec) { s.Volumes[0].ConfigMap.Items[0].Mode = nil }, []FieldID{FieldVolumeItemMode}},
		{"volume claim", func(s *corev1.PodSpec) { s.Volumes[2].PersistentVolumeClaim.ClaimName = "x" }, []FieldID{FieldVolumePVCClaim}},
		{"volume claim read-only", func(s *corev1.PodSpec) { s.Volumes[2].PersistentVolumeClaim.ReadOnly = true }, []FieldID{FieldVolumePVCReadOnly}},
		{"volume host path", func(s *corev1.PodSpec) { s.Volumes[3].HostPath.Path = "/x" }, []FieldID{FieldVolumeDetails}},
		{"mount path", mount(0, func(m *corev1.VolumeMount) { m.MountPath = "/x" }), []FieldID{FieldMountPresence, FieldMountPresence}},
		{"mount volume", mount(0, func(m *corev1.VolumeMount) { m.Name = "tls" }), []FieldID{FieldMountVolume}},
		{"mount read-only", mount(0, func(m *corev1.VolumeMount) { m.ReadOnly = false }), []FieldID{FieldMountReadOnly}},
		{"mount sub path", mount(0, func(m *corev1.VolumeMount) { m.SubPath = "" }), []FieldID{FieldMountSubPath}},
		{"mount sub path expression", mount(1, func(m *corev1.VolumeMount) { m.SubPathExpr = "x" }), []FieldID{FieldMountSubPathExpr}},
	}
)

func app(edit func(*corev1.Container)) func(*corev1.PodSpec) {
	return func(s *corev1.PodSpec) { edit(&s.Containers[0]) }
}

func request(name corev1.ResourceName, value string) func(*corev1.PodSpec) {
	return app(func(c *corev1.Container) { c.Resources.Requests[name] = resource.MustParse(value) })
}

func httpGet(edit func(*corev1.HTTPGetAction)) func(*corev1.PodSpec) {
	return app(func(c *corev1.Container) { edit(c.LivenessProbe.HTTPGet) })
}

func env(i int, edit func(*corev1.EnvVar)) func(*corev1.PodSpec) {
	return app(func(c *corev1.Container) { edit(&c.Env[i]) })
}

func mount(i int, edit func(*corev1.VolumeMount)) func(*corev1.PodSpec) {
	return app(func(c *corev1.Container) { edit(&c.VolumeMounts[i]) })
}

func TestEveryFieldChangeIsExactlyOneFinding(t *testing.T) {
	covered := map[FieldID]bool{}
	check := func(t *testing.T, w Workload, want []FieldID) {
		t.Helper()
		if got := fieldsOf(w); !slices.Equal(got, want) {
			t.Errorf("differences = %v, want %v\n%+v", got, want, w.Differences)
		}
		if w.Configuration != ConfigurationDifferent || !w.Coverage.Complete {
			t.Errorf("status %s with coverage %+v, want a completely covered difference", w.Configuration, w.Coverage)
		}
		for _, id := range want {
			covered[id] = true
		}
	}
	full := func(d *appsv1.Deployment) { d.Spec.Template = fullTemplate() }

	for _, tt := range podCases {
		t.Run(tt.name, func(t *testing.T) {
			ref, tgt := deployment("", "api", full), deployment("", "api", full)
			tt.edit(&tgt.Spec.Template.Spec)
			check(t, pairOf(t, ref, tgt), tt.want)
			check(t, pairOf(t, tgt, ref), tt.want) // the same finding from the other side
		})
	}
	for _, tt := range []struct {
		name string
		edit func(*appsv1.DeploymentSpec)
		want FieldID
	}{
		{"replicas", func(s *appsv1.DeploymentSpec) { s.Replicas = ptr(int32(5)) }, FieldScalingReplicas},
		{"strategy", func(s *appsv1.DeploymentSpec) {
			s.Strategy = appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
		}, FieldStrategyType},
		{"surge percent to number", func(s *appsv1.DeploymentSpec) { s.Strategy.RollingUpdate.MaxSurge = ptr(intstr.FromInt32(1)) }, FieldStrategyMaxSurge},
		{"unavailable", func(s *appsv1.DeploymentSpec) { s.Strategy.RollingUpdate.MaxUnavailable = ptr(intstr.FromInt32(0)) }, FieldStrategyMaxUnavailable},
		{"min ready", func(s *appsv1.DeploymentSpec) { s.MinReadySeconds = 5 }, FieldStrategyMinReadySeconds},
		{"deadline", func(s *appsv1.DeploymentSpec) { s.ProgressDeadlineSeconds = ptr(int32(60)) }, FieldStrategyProgressDeadline},
		{"history", func(s *appsv1.DeploymentSpec) { s.RevisionHistoryLimit = ptr(int32(0)) }, FieldStrategyRevisionHistory},
		{"paused", func(s *appsv1.DeploymentSpec) { s.Paused = true }, FieldStrategyPaused},
	} {
		t.Run("deployment "+tt.name, func(t *testing.T) {
			tgt := deployment("", "api", func(d *appsv1.Deployment) { tt.edit(&d.Spec) })
			check(t, pairOf(t, deployment("", "api"), tgt), []FieldID{tt.want})
		})
	}
	for _, tt := range []struct {
		name string
		edit func(*appsv1.StatefulSetSpec)
		want FieldID
	}{
		{"replicas", func(s *appsv1.StatefulSetSpec) { s.Replicas = ptr(int32(5)) }, FieldScalingReplicas},
		{"service", func(s *appsv1.StatefulSetSpec) { s.ServiceName = "x" }, FieldStatefulSetServiceName},
		{"pod management", func(s *appsv1.StatefulSetSpec) { s.PodManagementPolicy = appsv1.ParallelPodManagement }, FieldStatefulSetPodManagement},
		{"strategy", func(s *appsv1.StatefulSetSpec) {
			s.UpdateStrategy = appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}
		}, FieldStrategyType},
		{"partition", func(s *appsv1.StatefulSetSpec) { s.UpdateStrategy.RollingUpdate.Partition = ptr(int32(2)) }, FieldStrategyPartition},
		{"unavailable", func(s *appsv1.StatefulSetSpec) {
			s.UpdateStrategy.RollingUpdate.MaxUnavailable = ptr(intstr.FromInt32(2))
		}, FieldStrategyMaxUnavailable},
		{"min ready", func(s *appsv1.StatefulSetSpec) { s.MinReadySeconds = 5 }, FieldStrategyMinReadySeconds},
		{"history", func(s *appsv1.StatefulSetSpec) { s.RevisionHistoryLimit = nil }, FieldStrategyRevisionHistory},
	} {
		t.Run("statefulset "+tt.name, func(t *testing.T) {
			tgt := statefulSet("", "db", func(s *appsv1.StatefulSet) { tt.edit(&s.Spec) })
			check(t, pairOf(t, statefulSet("", "db"), tgt), []FieldID{tt.want})
		})
	}
	for _, tt := range []struct {
		name string
		edit func(*appsv1.DaemonSetSpec)
		want FieldID
	}{
		{"strategy", func(s *appsv1.DaemonSetSpec) {
			s.UpdateStrategy = appsv1.DaemonSetUpdateStrategy{Type: appsv1.OnDeleteDaemonSetStrategyType}
		}, FieldStrategyType},
		{"surge", func(s *appsv1.DaemonSetSpec) { s.UpdateStrategy.RollingUpdate.MaxSurge = ptr(intstr.FromInt32(1)) }, FieldStrategyMaxSurge},
		{"unavailable", func(s *appsv1.DaemonSetSpec) {
			s.UpdateStrategy.RollingUpdate.MaxUnavailable = ptr(intstr.FromString("10%"))
		}, FieldStrategyMaxUnavailable},
		{"min ready", func(s *appsv1.DaemonSetSpec) { s.MinReadySeconds = 5 }, FieldStrategyMinReadySeconds},
		{"history", func(s *appsv1.DaemonSetSpec) { s.RevisionHistoryLimit = nil }, FieldStrategyRevisionHistory},
	} {
		t.Run("daemonset "+tt.name, func(t *testing.T) {
			tgt := daemonSet("", "agent", func(d *appsv1.DaemonSet) { tt.edit(&d.Spec) })
			check(t, pairOf(t, daemonSet("", "agent"), tgt), []FieldID{tt.want})
		})
	}
	t.Run("autoscaler on one side", func(t *testing.T) {
		check(t, pairOf(t, deployment("", "api"), deployment("", "api"), hpa("qe", "apps/v1", "Deployment", "api")), []FieldID{FieldScalingMode})
	})
	for _, rule := range Fields() {
		if !covered[rule.ID] {
			t.Errorf("%s is in the policy, but no change produces it", rule.ID)
		}
	}
}

func TestIdenticalWorkloadMatchesCompletely(t *testing.T) {
	full := func(d *appsv1.Deployment) { d.Spec.Template = fullTemplate() }
	w := pairOf(t, deployment("", "api", full), deployment("", "api", full))
	if w.Configuration != ConfigurationMatch || !w.Coverage.Complete || w.Coverage.Matching < 80 {
		t.Fatalf("status %s, coverage %+v, differences %+v", w.Configuration, w.Coverage, w.Differences)
	}
	if want := []Category{CategoryConfigMapContents, CategorySecretContents}; !slices.Equal(w.Coverage.Limitations, want) {
		t.Errorf("limitations = %v, want %v: equal references are not equal contents", w.Coverage.Limitations, want)
	}
}

// A field neither side declares is not evidence of anything and is not
// counted.
func TestUndeclaredFieldsAreNotCounted(t *testing.T) {
	bare := func(d *appsv1.Deployment) {
		d.Spec = appsv1.DeploymentSpec{Replicas: ptr(int32(1)), Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "app"}}}}}
	}
	w := pairOf(t, deployment("", "api", bare), deployment("", "api", bare))
	// scaling.mode, scaling.replicas, strategy.min_ready_seconds,
	// strategy.paused, pod.service_account_name, container.presence and
	// image.repository.
	if w.Coverage.Applicable != 7 || w.Configuration != ConfigurationMatch {
		t.Fatalf("status %s, coverage %+v, want 7 applicable fields", w.Configuration, w.Coverage)
	}
}

func TestDifferenceSaysWhereAndWhat(t *testing.T) {
	full := func(d *appsv1.Deployment) { d.Spec.Template = fullTemplate() }
	ref, tgt := deployment("", "api", full), deployment("", "api", full)
	c := &tgt.Spec.Template.Spec.Containers[0]
	c.Image = "registry.example:5000/shop/api:1.5.0@sha256:" + digestA
	c.LivenessProbe.HTTPGet.Port = intstr.FromInt32(80)
	c.Env[0].Value = "debug"
	delete(c.Resources.Limits, "cpu")
	w := pairOf(t, ref, tgt)

	probeAt, envAt := appContainer, appContainer
	probeAt.Probe, envAt.Item = "liveness", "LOG_LEVEL"
	want := []Difference{
		{Field: FieldImageTag, Location: appContainer, Reference: declared("1.4.0"), Target: declared("1.5.0"),
			Images: &Images{Reference: ref.Spec.Template.Spec.Containers[0].Image, Target: c.Image}},
		{Field: FieldLimitCPU, Location: appContainer, Reference: declared("1"), Target: absent},
		{Field: FieldProbePort, Location: probeAt, Reference: declared("name:http"), Target: declared("80")},
		{Field: FieldEnvValue, Location: envAt, Reference: Value{State: ValueProtected}, Target: Value{State: ValueProtected}},
	}
	if len(w.Differences) != len(want) {
		t.Fatalf("differences = %+v", w.Differences)
	}
	for i, got := range w.Differences {
		if (got.Images == nil) != (want[i].Images == nil) || (got.Images != nil && *got.Images != *want[i].Images) {
			t.Errorf("images of %s = %+v", got.Field, got.Images)
		}
		got.Images, want[i].Images = nil, nil
		if got != want[i] {
			t.Errorf("difference %d = %+v, want %+v", i, got, want[i])
		}
	}
}
