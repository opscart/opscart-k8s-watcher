package compare

import (
	"testing"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func ptr[T any](v T) *T { return &v }

var readKinds = []clusterstate.ResourceKind{
	clusterstate.ResourceDeployments, clusterstate.ResourceStatefulSets, clusterstate.ResourceDaemonSets,
	clusterstate.ResourceHorizontalPodAutoscalers, clusterstate.ResourceNamespaces,
}

func namespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// snapshot publishes objects as one cluster in which every kind the engine
// reads is current, unless edit says otherwise. The namespace of every object
// exists; an empty one has to be among objects.
func snapshot(cluster string, objects []any, edit ...func(*clusterstate.ClusterState)) *clusterstate.ClusterSnapshot {
	var r clusterstate.ClusterResources
	known := map[string]bool{}
	for _, o := range objects {
		if name := o.(metav1.Object).GetNamespace(); name != "" && !known[name] {
			known[name] = true
			r.Namespaces = append(r.Namespaces, namespace(name))
		}
		switch o := o.(type) {
		case *corev1.Namespace:
			r.Namespaces = append(r.Namespaces, o)
		case *appsv1.Deployment:
			r.Deployments = append(r.Deployments, o)
		case *appsv1.StatefulSet:
			r.StatefulSets = append(r.StatefulSets, o)
		case *appsv1.DaemonSet:
			r.DaemonSets = append(r.DaemonSets, o)
		case *autoscalingv2.HorizontalPodAutoscaler:
			r.HorizontalPodAutoscalers = append(r.HorizontalPodAutoscalers, o)
		default:
			panic("unsupported fixture object")
		}
	}
	state := clusterstate.NewClusterState(cluster)
	state.Update(r)
	for _, kind := range readKinds {
		state.SetKindHealth(kind, clusterstate.AvailabilityCurrent, clusterstate.FailureNone)
	}
	for _, e := range edit {
		e(state)
	}
	return state.Publish()
}

func availability(kind clusterstate.ResourceKind, a clusterstate.Availability, f clusterstate.Failure) func(*clusterstate.ClusterState) {
	return func(s *clusterstate.ClusterState) { s.SetKindHealth(kind, a, f) }
}

func side(cluster, namespace string, s *clusterstate.ClusterSnapshot) Side {
	return Side{Cluster: cluster, Namespace: namespace, Snapshot: s}
}

func mustCompare(t testing.TB, req Request) *Result {
	t.Helper()
	result, err := Compare(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range result.Workloads {
		checkRow(t, w)
	}
	return result
}

// checkRow holds what must be true of every row in every test.
func checkRow(t testing.TB, w Workload) {
	t.Helper()
	c := w.Coverage
	if c.Applicable != c.Compared+c.Unavailable || c.Compared != c.Matching+c.Different ||
		c.Different != len(w.Differences) || c.Unavailable != len(w.Unavailable) {
		t.Errorf("%s/%s: inconsistent coverage %+v", w.Kind, w.Name, c)
	}
	type place struct {
		FieldID
		Location
	}
	seen := map[place]bool{}
	for _, d := range w.Differences {
		if p := (place{d.Field, d.Location}); seen[p] {
			t.Errorf("%s/%s: %v is listed twice", w.Kind, w.Name, p)
		} else {
			seen[p] = true
		}
		if d.Reference == d.Target && d.Reference.State != ValueProtected {
			t.Errorf("%s/%s: difference without a difference: %+v", w.Kind, w.Name, d)
		}
	}
	for _, g := range w.Unavailable {
		if p := (place{g.Field, g.Location}); seen[p] {
			t.Errorf("%s/%s: %v is listed twice", w.Kind, w.Name, p)
		} else {
			seen[p] = true
		}
	}
}

// pairOf compares two objects as the same workload in two namespaces of one
// cluster and returns the only row.
func pairOf(t testing.TB, ref, tgt any, extra ...any) Workload {
	t.Helper()
	ref.(metav1.Object).SetNamespace("dev")
	tgt.(metav1.Object).SetNamespace("qe")
	snap := snapshot("c1", append([]any{ref, tgt}, extra...))
	result := mustCompare(t, Request{Reference: side("c1", "dev", snap), Target: side("c1", "qe", snap)})
	if len(result.Workloads) != 1 {
		t.Fatalf("rows = %+v, want one", result.Workloads)
	}
	return result.Workloads[0]
}

func fieldsOf(w Workload) []FieldID {
	var out []FieldID
	for _, d := range w.Differences {
		out = append(out, d.Field)
	}
	return out
}

// template is a small valid Pod template.
func template(edit ...func(*corev1.PodSpec)) corev1.PodTemplateSpec {
	spec := corev1.PodSpec{
		RestartPolicy: corev1.RestartPolicyAlways,
		Containers: []corev1.Container{{
			Name: "app", Image: "registry.example:5000/shop/api:1.4.0", ImagePullPolicy: corev1.PullIfNotPresent,
		}},
	}
	for _, e := range edit {
		e(&spec)
	}
	return corev1.PodTemplateSpec{Spec: spec}
}

func deployment(namespace, name string, edit ...func(*appsv1.Deployment)) *appsv1.Deployment {
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr(int32(3)), Template: template(),
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDeployment{
					MaxSurge: ptr(intstr.FromString("25%")), MaxUnavailable: ptr(intstr.FromString("25%")),
				}},
			ProgressDeadlineSeconds: ptr(int32(600)), RevisionHistoryLimit: ptr(int32(10)),
		},
	}
	for _, e := range edit {
		e(d)
	}
	if d.Status.Replicas == 0 && d.Status.ObservedGeneration == 0 {
		settle(d)
	}
	return d
}

// settle makes d a finished rollout with every Pod ready.
func settle(d *appsv1.Deployment) {
	n := *d.Spec.Replicas
	d.Status = appsv1.DeploymentStatus{Replicas: n, UpdatedReplicas: n, ReadyReplicas: n, AvailableReplicas: n,
		Conditions: d.Status.Conditions}
}

func statefulSet(namespace, name string, edit ...func(*appsv1.StatefulSet)) *appsv1.StatefulSet {
	s := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr(int32(3)), Template: template(), ServiceName: "db", PodManagementPolicy: appsv1.OrderedReadyPodManagement,
			UpdateStrategy: appsv1.StatefulSetUpdateStrategy{Type: appsv1.RollingUpdateStatefulSetStrategyType,
				RollingUpdate: &appsv1.RollingUpdateStatefulSetStrategy{Partition: ptr(int32(0))}},
			RevisionHistoryLimit: ptr(int32(10)),
		},
		Status: appsv1.StatefulSetStatus{Replicas: 3, ReadyReplicas: 3, AvailableReplicas: 3, UpdatedReplicas: 3,
			CurrentRevision: "r1", UpdateRevision: "r1"},
	}
	for _, e := range edit {
		e(s)
	}
	return s
}

func daemonSet(namespace, name string, edit ...func(*appsv1.DaemonSet)) *appsv1.DaemonSet {
	d := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: appsv1.DaemonSetSpec{
			Template: template(),
			UpdateStrategy: appsv1.DaemonSetUpdateStrategy{Type: appsv1.RollingUpdateDaemonSetStrategyType,
				RollingUpdate: &appsv1.RollingUpdateDaemonSet{MaxSurge: ptr(intstr.FromInt32(0)), MaxUnavailable: ptr(intstr.FromInt32(1))}},
			RevisionHistoryLimit: ptr(int32(10)),
		},
		Status: appsv1.DaemonSetStatus{DesiredNumberScheduled: 4, CurrentNumberScheduled: 4, UpdatedNumberScheduled: 4,
			NumberReady: 4, NumberAvailable: 4},
	}
	for _, e := range edit {
		e(d)
	}
	return d
}

func hpa(namespace, apiVersion, kind, target string) *autoscalingv2.HorizontalPodAutoscaler {
	return &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: target + "-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{MaxReplicas: 10,
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{APIVersion: apiVersion, Kind: kind, Name: target}},
	}
}

func quantities(pairs ...string) corev1.ResourceList {
	list := corev1.ResourceList{}
	for i := 0; i < len(pairs); i += 2 {
		list[corev1.ResourceName(pairs[i])] = resource.MustParse(pairs[i+1])
	}
	return list
}

func literal(name, value string) corev1.EnvVar { return corev1.EnvVar{Name: name, Value: value} }

func fromConfigMap(name, configMap, key string) corev1.EnvVar {
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: configMap}, Key: key}}}
}

func fromSecret(name, secret, key string) corev1.EnvVar {
	return corev1.EnvVar{Name: name, ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: secret}, Key: key}}}
}

func httpProbe(path string, port intstr.IntOrString) *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: path, Port: port, Scheme: corev1.URISchemeHTTP}},
		PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: 3,
	}
}

// fullTemplate uses every compared Pod template field at least once.
func fullTemplate() corev1.PodTemplateSpec {
	exec := &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"check", "--fast"}}},
		PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: 3}
	return corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		RestartPolicy: corev1.RestartPolicyAlways, ServiceAccountName: "api", AutomountServiceAccountToken: ptr(true),
		InitContainers: []corev1.Container{
			{Name: "migrate", Image: "shop/migrate:1", ImagePullPolicy: corev1.PullAlways},
			{Name: "seed", Image: "shop/seed:1", ImagePullPolicy: corev1.PullAlways},
			{Name: "proxy", Image: "mesh/proxy:2", RestartPolicy: ptr(corev1.ContainerRestartPolicyAlways)},
		},
		Containers: []corev1.Container{
			{
				Name: "app", ImagePullPolicy: corev1.PullIfNotPresent,
				Image:   "registry.example:5000/shop/api:1.4.0@sha256:" + digestA,
				Command: []string{"serve"}, Args: []string{"--port", "8080"},
				Resources: corev1.ResourceRequirements{
					Requests: quantities("cpu", "250m", "memory", "256Mi", "ephemeral-storage", "1Gi", "example.com/gpu", "1"),
					Limits:   quantities("cpu", "1", "memory", "512Mi", "ephemeral-storage", "2Gi", "example.com/gpu", "1"),
				},
				LivenessProbe: &corev1.Probe{
					ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/live?key=a", Host: "internal",
						Port: intstr.FromString("http"), Scheme: corev1.URISchemeHTTP,
						HTTPHeaders: []corev1.HTTPHeader{{Name: "Authorization", Value: "a"}, {Name: "X-Check", Value: "1"}}}},
					InitialDelaySeconds: 5, PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: 3,
					TerminationGracePeriodSeconds: ptr(int64(20)),
				},
				ReadinessProbe: exec,
				StartupProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: 9000, Service: ptr("health")}},
					PeriodSeconds: 10, TimeoutSeconds: 1, SuccessThreshold: 1, FailureThreshold: 30},
				Env: []corev1.EnvVar{
					literal("LOG_LEVEL", "info"), fromConfigMap("REGION", "settings", "region"), fromSecret("DB_PASSWORD", "db", "password"),
					{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "status.podIP"}}},
					{Name: "MEM", ValueFrom: &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{
						// Unlike a parsed quantity, this one has no cached text yet.
						ContainerName: "app", Resource: "limits.memory", Divisor: *resource.NewQuantity(1<<20, resource.BinarySI)}}},
					literal("HOST", "db"), literal("URL", "tcp://$(HOST)"),
				},
				EnvFrom: []corev1.EnvFromSource{
					{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "common"}}},
					{Prefix: "X_", SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "shared"}}},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "config", MountPath: "/etc/app", ReadOnly: true, SubPath: "app"},
					{Name: "data", MountPath: "/data", SubPathExpr: "$(POD_IP)"},
				},
			},
			{Name: "log", Image: "log:3", RestartPolicy: ptr(corev1.ContainerRestartPolicy("OnFailure"))},
		},
		Volumes: []corev1.Volume{
			{Name: "config", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: "app-config"}, DefaultMode: ptr(int32(0o644)),
				Items: []corev1.KeyToPath{{Key: "app.yaml", Path: "app.yaml", Mode: ptr(int32(0o600))}, {Key: "log.yaml", Path: "log.yaml"}}}}},
			{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "tls", DefaultMode: ptr(int32(0o400))}}},
			{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}},
			{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log"}}},
		},
	}}
}

const (
	digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)
