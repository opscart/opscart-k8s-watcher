package compare

import (
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
)

// structure marks a field whose own fields are listed instead.
const structure = "structure"

// treatment says what the policy does with every field of the API types a
// workload is made of: a FieldID that compares it, a Category that excludes
// it, or structure.
var treatment = map[reflect.Type]map[string]string{
	reflect.TypeFor[appsv1.DeploymentSpec](): {
		"Replicas": string(FieldScalingReplicas), "Selector": string(CategoryLabels), "Template": structure, "Strategy": structure,
		"MinReadySeconds": string(FieldStrategyMinReadySeconds), "RevisionHistoryLimit": string(FieldStrategyRevisionHistory),
		"Paused": string(FieldStrategyPaused), "ProgressDeadlineSeconds": string(FieldStrategyProgressDeadline),
	},
	reflect.TypeFor[appsv1.DeploymentStrategy]():      {"Type": string(FieldStrategyType), "RollingUpdate": structure},
	reflect.TypeFor[appsv1.RollingUpdateDeployment](): {"MaxUnavailable": string(FieldStrategyMaxUnavailable), "MaxSurge": string(FieldStrategyMaxSurge)},
	reflect.TypeFor[appsv1.StatefulSetSpec](): {
		"Replicas": string(FieldScalingReplicas), "Selector": string(CategoryLabels), "Template": structure,
		"VolumeClaimTemplates": string(CategoryClaimTemplates), "ServiceName": string(FieldStatefulSetServiceName),
		"PodManagementPolicy": string(FieldStatefulSetPodManagement), "UpdateStrategy": structure,
		"RevisionHistoryLimit": string(FieldStrategyRevisionHistory), "MinReadySeconds": string(FieldStrategyMinReadySeconds),
		"PersistentVolumeClaimRetentionPolicy": string(CategoryClaimTemplates), "Ordinals": string(CategoryOrdinals),
	},
	reflect.TypeFor[appsv1.StatefulSetUpdateStrategy]():        {"Type": string(FieldStrategyType), "RollingUpdate": structure},
	reflect.TypeFor[appsv1.RollingUpdateStatefulSetStrategy](): {"Partition": string(FieldStrategyPartition), "MaxUnavailable": string(FieldStrategyMaxUnavailable)},
	reflect.TypeFor[appsv1.DaemonSetSpec](): {
		"Selector": string(CategoryLabels), "Template": structure, "UpdateStrategy": structure,
		"MinReadySeconds": string(FieldStrategyMinReadySeconds), "RevisionHistoryLimit": string(FieldStrategyRevisionHistory),
	},
	reflect.TypeFor[appsv1.DaemonSetUpdateStrategy](): {"Type": string(FieldStrategyType), "RollingUpdate": structure},
	reflect.TypeFor[appsv1.RollingUpdateDaemonSet]():  {"MaxUnavailable": string(FieldStrategyMaxUnavailable), "MaxSurge": string(FieldStrategyMaxSurge)},
	reflect.TypeFor[corev1.PodTemplateSpec]():         {"ObjectMeta": string(CategoryLabels), "Spec": structure},
	reflect.TypeFor[corev1.PodSpec](): {
		"Volumes": structure, "InitContainers": structure, "Containers": structure,
		"EphemeralContainers": string(CategoryGeneratedMetadata), // never part of a template
		"RestartPolicy":       string(FieldPodRestartPolicy), "ServiceAccountName": string(FieldPodServiceAccount),
		"DeprecatedServiceAccount":     string(FieldPodServiceAccount), // the API server keeps both equal
		"AutomountServiceAccountToken": string(FieldPodAutomountToken),

		"TerminationGracePeriodSeconds": string(CategoryPodLifecycle), "ActiveDeadlineSeconds": string(CategoryPodLifecycle),
		"ReadinessGates": string(CategoryPodLifecycle),

		"NodeSelector": string(CategoryScheduling), "NodeName": string(CategoryScheduling), "Affinity": string(CategoryScheduling),
		"SchedulerName": string(CategoryScheduling), "Tolerations": string(CategoryScheduling), "PriorityClassName": string(CategoryScheduling),
		"Priority": string(CategoryScheduling), "PreemptionPolicy": string(CategoryScheduling), "SchedulingGates": string(CategoryScheduling),
		"TopologySpreadConstraints": string(CategoryScheduling), "RuntimeClassName": string(CategoryScheduling), "Overhead": string(CategoryScheduling),
		"OS": string(CategoryScheduling),

		"DNSPolicy": string(CategoryPodNetwork), "DNSConfig": string(CategoryPodNetwork), "HostNetwork": string(CategoryPodNetwork),
		"HostPID": string(CategoryPodNetwork), "HostIPC": string(CategoryPodNetwork), "ShareProcessNamespace": string(CategoryPodNetwork),
		"Hostname": string(CategoryPodNetwork), "Subdomain": string(CategoryPodNetwork), "HostAliases": string(CategoryPodNetwork),
		"EnableServiceLinks": string(CategoryPodNetwork), "SetHostnameAsFQDN": string(CategoryPodNetwork),

		"SecurityContext": string(CategorySecurityContext), "HostUsers": string(CategorySecurityContext),
		"ImagePullSecrets": string(CategoryPullSecrets), "ResourceClaims": string(CategoryDeviceClaims),
	},
	reflect.TypeFor[corev1.Container](): {
		"Name": string(FieldContainerPresence), "Image": string(FieldImageTag), "Command": string(FieldContainerCommand), "Args": string(FieldContainerArgs),
		"EnvFrom": structure, "Env": structure, "Resources": structure, "RestartPolicy": string(FieldContainerRestartPolicy),
		"VolumeMounts": structure, "LivenessProbe": structure, "ReadinessProbe": structure, "StartupProbe": structure,
		"ImagePullPolicy": string(FieldImagePullPolicy),

		"Ports": string(CategoryContainerPorts), "VolumeDevices": string(CategoryDeviceClaims), "SecurityContext": string(CategorySecurityContext),
		"WorkingDir": string(CategoryContainerRuntime), "ResizePolicy": string(CategoryContainerRuntime), "Lifecycle": string(CategoryContainerRuntime),
		"TerminationMessagePath": string(CategoryContainerRuntime), "TerminationMessagePolicy": string(CategoryContainerRuntime),
		"Stdin": string(CategoryContainerRuntime), "StdinOnce": string(CategoryContainerRuntime), "TTY": string(CategoryContainerRuntime),
	},
	reflect.TypeFor[corev1.ResourceRequirements](): {"Limits": string(FieldLimitCPU), "Requests": string(FieldRequestCPU), "Claims": string(CategoryDeviceClaims)},
	reflect.TypeFor[corev1.Probe](): {
		"ProbeHandler": structure, "InitialDelaySeconds": string(FieldProbeInitialDelay), "TimeoutSeconds": string(FieldProbeTimeout),
		"PeriodSeconds": string(FieldProbePeriod), "SuccessThreshold": string(FieldProbeSuccessThreshold),
		"FailureThreshold": string(FieldProbeFailureThreshold), "TerminationGracePeriodSeconds": string(FieldProbeTerminationGrace),
	},
	reflect.TypeFor[corev1.ProbeHandler](): {"Exec": structure, "HTTPGet": structure, "TCPSocket": structure, "GRPC": structure},
	reflect.TypeFor[corev1.ExecAction]():   {"Command": string(FieldProbeExecCommand)},
	reflect.TypeFor[corev1.HTTPGetAction](): {"Path": string(FieldProbeHTTPPath), "Port": string(FieldProbePort), "Host": string(FieldProbeHost),
		"Scheme": string(FieldProbeHTTPScheme), "HTTPHeaders": string(FieldProbeHTTPHeaderValue)},
	reflect.TypeFor[corev1.TCPSocketAction]():     {"Port": string(FieldProbePort), "Host": string(FieldProbeHost)},
	reflect.TypeFor[corev1.GRPCAction]():          {"Port": string(FieldProbePort), "Service": string(FieldProbeGRPCService)},
	reflect.TypeFor[corev1.EnvVar]():              {"Name": string(FieldEnvPresence), "Value": string(FieldEnvValue), "ValueFrom": structure},
	reflect.TypeFor[corev1.EnvVarSource]():        {"FieldRef": structure, "ResourceFieldRef": structure, "ConfigMapKeyRef": structure, "SecretKeyRef": structure},
	reflect.TypeFor[corev1.ObjectFieldSelector](): {"APIVersion": string(FieldEnvFieldAPIVersion), "FieldPath": string(FieldEnvFieldPath)},
	reflect.TypeFor[corev1.ResourceFieldSelector](): {"ContainerName": string(FieldEnvResourceContainer), "Resource": string(FieldEnvResourceName),
		"Divisor": string(FieldEnvResourceDivisor)},
	reflect.TypeFor[corev1.ConfigMapKeySelector](): {"LocalObjectReference": string(FieldEnvConfigMapName), "Key": string(FieldEnvConfigMapKey), "Optional": string(FieldEnvOptional)},
	reflect.TypeFor[corev1.SecretKeySelector]():    {"LocalObjectReference": string(FieldEnvSecretName), "Key": string(FieldEnvSecretKey), "Optional": string(FieldEnvOptional)},
	reflect.TypeFor[corev1.EnvFromSource]():        {"Prefix": string(FieldEnvFromSource), "ConfigMapRef": structure, "SecretRef": structure},
	reflect.TypeFor[corev1.ConfigMapEnvSource]():   {"LocalObjectReference": string(FieldEnvFromSource), "Optional": string(FieldEnvFromOptional)},
	reflect.TypeFor[corev1.SecretEnvSource]():      {"LocalObjectReference": string(FieldEnvFromSource), "Optional": string(FieldEnvFromOptional)},
	reflect.TypeFor[corev1.VolumeMount](): {"Name": string(FieldMountVolume), "ReadOnly": string(FieldMountReadOnly), "MountPath": string(FieldMountPresence),
		"SubPath": string(FieldMountSubPath), "SubPathExpr": string(FieldMountSubPathExpr), "MountPropagation": string(CategoryMountPropagation)},
	reflect.TypeFor[corev1.ConfigMapVolumeSource](): {"LocalObjectReference": string(FieldVolumeConfigMapName), "Items": structure,
		"DefaultMode": string(FieldVolumeDefaultMode), "Optional": string(FieldVolumeOptional)},
	reflect.TypeFor[corev1.SecretVolumeSource](): {"SecretName": string(FieldVolumeSecretName), "Items": structure,
		"DefaultMode": string(FieldVolumeDefaultMode), "Optional": string(FieldVolumeOptional)},
	reflect.TypeFor[corev1.KeyToPath]():                         {"Key": string(FieldVolumeItemKey), "Path": string(FieldVolumeItemPresence), "Mode": string(FieldVolumeItemMode)},
	reflect.TypeFor[corev1.PersistentVolumeClaimVolumeSource](): {"ClaimName": string(FieldVolumePVCClaim), "ReadOnly": string(FieldVolumePVCReadOnly)},
}

// A match must never hide a field nobody decided about. This fails when a
// Kubernetes API upgrade adds one.
func TestEveryAPIFieldIsComparedOrExcluded(t *testing.T) {
	known := map[string]bool{structure: true}
	for _, r := range Fields() {
		known[string(r.ID)] = true
	}
	for _, c := range Exclusions(StatefulSet) {
		known[string(c)] = true
	}
	for typ, fields := range treatment {
		fields = maps.Clone(fields)
		for i := range typ.NumField() {
			name := typ.Field(i).Name
			if got, ok := fields[name]; !ok {
				t.Errorf("%s.%s is neither compared nor excluded", typ, name)
			} else if !known[got] {
				t.Errorf("%s.%s names %q, which the policy does not have", typ, name, got)
			}
			delete(fields, name)
		}
		for name := range fields {
			t.Errorf("%s has no field %s", typ, name)
		}
	}
}

func TestFieldRules(t *testing.T) {
	seen := map[FieldID]bool{}
	var protected []FieldID
	for _, r := range Fields() {
		if seen[r.ID] || r.Class == "" {
			t.Errorf("rule %+v is repeated or has no class", r)
		}
		seen[r.ID] = true
		if r.Protected {
			protected = append(protected, r.ID)
		}
	}
	want := []FieldID{FieldContainerCommand, FieldContainerArgs, FieldImageReference, FieldProbeHTTPQuery, FieldProbeHTTPHeaderValue,
		FieldProbeExecCommand, FieldEnvValue, FieldEnvDuplicates, FieldVolumeDetails}
	if !slices.Equal(protected, want) {
		t.Errorf("protected fields = %v, want %v", protected, want)
	}
	// A field without a rule must not show its value.
	c := comparer{row: &Workload{}}
	c.differ("new.field", Location{}, declared("secret"), absent)
	if d := c.row.Differences[0]; d.Reference != (Value{State: ValueProtected}) || d.Target != absent {
		t.Errorf("unruled field = %+v", d)
	}
}

func TestExclusionsPerKind(t *testing.T) {
	for kind, want := range map[Kind][]Category{Deployment: {CategoryHPA}, StatefulSet: {CategoryHPA, CategoryClaimTemplates, CategoryOrdinals}, DaemonSet: nil} {
		got := Exclusions(kind)
		if tail := got[len(got)-len(want):]; !slices.Equal(tail, want) {
			t.Errorf("%s ends with %v, want %v", kind, tail, want)
		}
	}
	if slices.Contains(Exclusions(DaemonSet), CategoryHPA) {
		t.Error("a DaemonSet has no autoscaler to leave out")
	}
}

func TestPolicyDocumentNamesEveryFieldAndCategory(t *testing.T) {
	doc, err := os.ReadFile("../../docs/Workload-Comparison.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	for _, r := range Fields() {
		if !strings.Contains(text, "`"+string(r.ID)+"`") {
			t.Errorf("%s is not documented", r.ID)
		}
	}
	for _, c := range Exclusions(StatefulSet) {
		if !strings.Contains(text, "`"+string(c)+"`") {
			t.Errorf("category %s is not documented", c)
		}
	}
	if !strings.Contains(text, "Policy version: `"+string(CurrentPolicy)+"`") {
		t.Error("the document is for another policy version")
	}
}
