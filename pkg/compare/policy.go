package compare

import "slices"

// PolicyVersion identifies the set of compared fields and the rules for
// comparing and counting them. Results of different versions must not be
// compared with each other. Change it when a rule or a field ID changes.
type PolicyVersion string

const (
	PolicyV1      PolicyVersion = "v1"
	CurrentPolicy               = PolicyV1
)

// FieldID is a stable identifier for rendering, filtering and export. The
// part before the first dot groups related fields.
type FieldID string

const (
	FieldScalingMode     FieldID = "scaling.mode"
	FieldScalingReplicas FieldID = "scaling.replicas"

	FieldStrategyType             FieldID = "strategy.type"
	FieldStrategyMaxSurge         FieldID = "strategy.max_surge"
	FieldStrategyMaxUnavailable   FieldID = "strategy.max_unavailable"
	FieldStrategyPartition        FieldID = "strategy.partition"
	FieldStrategyMinReadySeconds  FieldID = "strategy.min_ready_seconds"
	FieldStrategyProgressDeadline FieldID = "strategy.progress_deadline_seconds"
	FieldStrategyRevisionHistory  FieldID = "strategy.revision_history_limit"
	FieldStrategyPaused           FieldID = "strategy.paused"
	FieldStatefulSetServiceName   FieldID = "statefulset.service_name"
	FieldStatefulSetPodManagement FieldID = "statefulset.pod_management_policy"

	FieldPodServiceAccount FieldID = "pod.service_account_name"
	FieldPodAutomountToken FieldID = "pod.automount_service_account_token"
	FieldPodRestartPolicy  FieldID = "pod.restart_policy"
	FieldPodInitOrder      FieldID = "pod.init_order"

	FieldContainerPresence      FieldID = "container.presence"
	FieldContainerType          FieldID = "container.type"
	FieldContainerRestartPolicy FieldID = "container.restart_policy"
	FieldContainerCommand       FieldID = "container.command"
	FieldContainerArgs          FieldID = "container.args"

	FieldImageRegistry   FieldID = "image.registry"
	FieldImageRepository FieldID = "image.repository"
	FieldImageTag        FieldID = "image.tag"
	FieldImageDigest     FieldID = "image.digest"
	// FieldImageReference stands for the parts when a reference cannot be
	// split into them.
	FieldImageReference  FieldID = "image.reference"
	FieldImagePullPolicy FieldID = "image.pull_policy"

	FieldRequestCPU       FieldID = "resources.requests.cpu"
	FieldRequestMemory    FieldID = "resources.requests.memory"
	FieldRequestEphemeral FieldID = "resources.requests.ephemeral_storage"
	FieldRequestOther     FieldID = "resources.requests.other"
	FieldLimitCPU         FieldID = "resources.limits.cpu"
	FieldLimitMemory      FieldID = "resources.limits.memory"
	FieldLimitEphemeral   FieldID = "resources.limits.ephemeral_storage"
	FieldLimitOther       FieldID = "resources.limits.other"

	FieldProbePresence         FieldID = "probe.presence"
	FieldProbeHandler          FieldID = "probe.handler"
	FieldProbePort             FieldID = "probe.port"
	FieldProbeHost             FieldID = "probe.host"
	FieldProbeHTTPPath         FieldID = "probe.http_path"
	FieldProbeHTTPQuery        FieldID = "probe.http_query"
	FieldProbeHTTPScheme       FieldID = "probe.http_scheme"
	FieldProbeHTTPHeader       FieldID = "probe.http_header"
	FieldProbeHTTPHeaderValue  FieldID = "probe.http_header_value"
	FieldProbeExecCommand      FieldID = "probe.exec_command"
	FieldProbeGRPCService      FieldID = "probe.grpc_service"
	FieldProbeInitialDelay     FieldID = "probe.initial_delay_seconds"
	FieldProbePeriod           FieldID = "probe.period_seconds"
	FieldProbeTimeout          FieldID = "probe.timeout_seconds"
	FieldProbeSuccessThreshold FieldID = "probe.success_threshold"
	FieldProbeFailureThreshold FieldID = "probe.failure_threshold"
	FieldProbeTerminationGrace FieldID = "probe.termination_grace_period_seconds"

	FieldEnvPresence          FieldID = "env.presence"
	FieldEnvSource            FieldID = "env.source"
	FieldEnvValue             FieldID = "env.value"
	FieldEnvConfigMapName     FieldID = "env.configmap_name"
	FieldEnvConfigMapKey      FieldID = "env.configmap_key"
	FieldEnvSecretName        FieldID = "env.secret_name"
	FieldEnvSecretKey         FieldID = "env.secret_key"
	FieldEnvOptional          FieldID = "env.optional"
	FieldEnvFieldPath         FieldID = "env.field_path"
	FieldEnvFieldAPIVersion   FieldID = "env.field_api_version"
	FieldEnvResourceContainer FieldID = "env.resource_container"
	FieldEnvResourceName      FieldID = "env.resource_name"
	FieldEnvResourceDivisor   FieldID = "env.resource_divisor"
	FieldEnvDuplicates        FieldID = "env.duplicates"
	FieldEnvOrder             FieldID = "env.order"
	FieldEnvFromSource        FieldID = "env_from.source"
	FieldEnvFromOptional      FieldID = "env_from.optional"
	FieldEnvFromOrder         FieldID = "env_from.order"

	FieldVolumePresence      FieldID = "volume.presence"
	FieldVolumeSource        FieldID = "volume.source"
	FieldVolumeConfigMapName FieldID = "volume.configmap_name"
	FieldVolumeSecretName    FieldID = "volume.secret_name"
	FieldVolumeOptional      FieldID = "volume.optional"
	FieldVolumeDefaultMode   FieldID = "volume.default_mode"
	FieldVolumeSelection     FieldID = "volume.key_selection"
	FieldVolumeItemPresence  FieldID = "volume.item_presence"
	FieldVolumeItemKey       FieldID = "volume.item_key"
	FieldVolumeItemMode      FieldID = "volume.item_mode"
	FieldVolumePVCClaim      FieldID = "volume.pvc_claim_name"
	FieldVolumePVCReadOnly   FieldID = "volume.pvc_read_only"
	FieldVolumeDetails       FieldID = "volume.details"
	FieldMountPresence       FieldID = "mount.presence"
	FieldMountVolume         FieldID = "mount.volume"
	FieldMountReadOnly       FieldID = "mount.read_only"
	FieldMountSubPath        FieldID = "mount.sub_path"
	FieldMountSubPathExpr    FieldID = "mount.sub_path_expr"
)

// Class says when a field is comparable. Whether its value may be shown is a
// separate property.
type Class string

const (
	// ClassConfiguration is compared whenever a side declares it.
	ClassConfiguration Class = "configuration"
	// ClassConditional is compared only when a condition named in
	// docs/Workload-Comparison.md holds, such as "no autoscaler owns it".
	ClassConditional Class = "conditional"
)

// FieldRule is the policy for one field.
type FieldRule struct {
	ID    FieldID
	Class Class
	// Protected fields are compared, but their values never leave the
	// engine.
	Protected bool
}

var fieldRules = []FieldRule{
	{FieldScalingMode, ClassConfiguration, false},
	{FieldScalingReplicas, ClassConditional, false},

	{FieldStrategyType, ClassConfiguration, false},
	{FieldStrategyMaxSurge, ClassConditional, false},
	{FieldStrategyMaxUnavailable, ClassConditional, false},
	{FieldStrategyPartition, ClassConditional, false},
	{FieldStrategyMinReadySeconds, ClassConfiguration, false},
	{FieldStrategyProgressDeadline, ClassConfiguration, false},
	{FieldStrategyRevisionHistory, ClassConfiguration, false},
	{FieldStrategyPaused, ClassConfiguration, false},
	{FieldStatefulSetServiceName, ClassConfiguration, false},
	{FieldStatefulSetPodManagement, ClassConfiguration, false},

	{FieldPodServiceAccount, ClassConfiguration, false},
	{FieldPodAutomountToken, ClassConfiguration, false},
	{FieldPodRestartPolicy, ClassConfiguration, false},
	{FieldPodInitOrder, ClassConditional, false},

	{FieldContainerPresence, ClassConfiguration, false},
	{FieldContainerType, ClassConfiguration, false},
	{FieldContainerRestartPolicy, ClassConfiguration, false},
	{FieldContainerCommand, ClassConfiguration, true},
	{FieldContainerArgs, ClassConfiguration, true},

	{FieldImageRegistry, ClassConfiguration, false},
	{FieldImageRepository, ClassConfiguration, false},
	{FieldImageTag, ClassConfiguration, false},
	{FieldImageDigest, ClassConfiguration, false},
	{FieldImageReference, ClassConditional, true},
	{FieldImagePullPolicy, ClassConfiguration, false},

	{FieldRequestCPU, ClassConfiguration, false},
	{FieldRequestMemory, ClassConfiguration, false},
	{FieldRequestEphemeral, ClassConfiguration, false},
	{FieldRequestOther, ClassConfiguration, false},
	{FieldLimitCPU, ClassConfiguration, false},
	{FieldLimitMemory, ClassConfiguration, false},
	{FieldLimitEphemeral, ClassConfiguration, false},
	{FieldLimitOther, ClassConfiguration, false},

	{FieldProbePresence, ClassConfiguration, false},
	{FieldProbeHandler, ClassConfiguration, false},
	{FieldProbePort, ClassConditional, false},
	{FieldProbeHost, ClassConditional, false},
	{FieldProbeHTTPPath, ClassConditional, false},
	{FieldProbeHTTPQuery, ClassConditional, true},
	{FieldProbeHTTPScheme, ClassConditional, false},
	{FieldProbeHTTPHeader, ClassConditional, false},
	{FieldProbeHTTPHeaderValue, ClassConditional, true},
	{FieldProbeExecCommand, ClassConditional, true},
	{FieldProbeGRPCService, ClassConditional, false},
	{FieldProbeInitialDelay, ClassConfiguration, false},
	{FieldProbePeriod, ClassConfiguration, false},
	{FieldProbeTimeout, ClassConfiguration, false},
	{FieldProbeSuccessThreshold, ClassConfiguration, false},
	{FieldProbeFailureThreshold, ClassConfiguration, false},
	{FieldProbeTerminationGrace, ClassConfiguration, false},

	{FieldEnvPresence, ClassConfiguration, false},
	{FieldEnvSource, ClassConfiguration, false},
	{FieldEnvValue, ClassConditional, true},
	{FieldEnvConfigMapName, ClassConditional, false},
	{FieldEnvConfigMapKey, ClassConditional, false},
	{FieldEnvSecretName, ClassConditional, false},
	{FieldEnvSecretKey, ClassConditional, false},
	{FieldEnvOptional, ClassConditional, false},
	{FieldEnvFieldPath, ClassConditional, false},
	{FieldEnvFieldAPIVersion, ClassConditional, false},
	{FieldEnvResourceContainer, ClassConditional, false},
	{FieldEnvResourceName, ClassConditional, false},
	{FieldEnvResourceDivisor, ClassConditional, false},
	{FieldEnvDuplicates, ClassConditional, true},
	{FieldEnvOrder, ClassConditional, false},
	{FieldEnvFromSource, ClassConfiguration, false},
	{FieldEnvFromOptional, ClassConditional, false},
	{FieldEnvFromOrder, ClassConditional, false},

	{FieldVolumePresence, ClassConfiguration, false},
	{FieldVolumeSource, ClassConfiguration, false},
	{FieldVolumeConfigMapName, ClassConditional, false},
	{FieldVolumeSecretName, ClassConditional, false},
	{FieldVolumeOptional, ClassConditional, false},
	{FieldVolumeDefaultMode, ClassConditional, false},
	{FieldVolumeSelection, ClassConditional, false},
	{FieldVolumeItemPresence, ClassConditional, false},
	{FieldVolumeItemKey, ClassConditional, false},
	{FieldVolumeItemMode, ClassConditional, false},
	{FieldVolumePVCClaim, ClassConditional, false},
	{FieldVolumePVCReadOnly, ClassConditional, false},
	{FieldVolumeDetails, ClassConditional, true},
	{FieldMountPresence, ClassConfiguration, false},
	{FieldMountVolume, ClassConfiguration, false},
	{FieldMountReadOnly, ClassConfiguration, false},
	{FieldMountSubPath, ClassConfiguration, false},
	{FieldMountSubPathExpr, ClassConfiguration, false},
}

// visible holds the fields whose values may be shown. A field missing from
// the rules is therefore protected.
var visible = func() map[FieldID]bool {
	m := make(map[FieldID]bool, len(fieldRules))
	for _, r := range fieldRules {
		m[r.ID] = !r.Protected
	}
	return m
}()

// Fields returns the current policy's rules in a stable order.
func Fields() []FieldRule { return slices.Clone(fieldRules) }

// Category names something the policy does not compare. A match says nothing
// about it.
type Category string

const (
	CategoryGeneratedMetadata Category = "generated-metadata"
	CategoryLabels            Category = "labels-annotations-selectors"
	CategoryHPA               Category = "autoscaler-configuration"
	CategoryScheduling        Category = "scheduling"
	CategorySecurityContext   Category = "security-context"
	CategoryPodNetwork        Category = "pod-network-and-host"
	CategoryPodLifecycle      Category = "pod-lifecycle"
	CategoryPullSecrets       Category = "image-pull-secrets"
	CategoryContainerPorts    Category = "container-ports"
	CategoryContainerRuntime  Category = "container-lifecycle-and-terminal"
	CategoryDeviceClaims      Category = "devices-and-resource-claims"
	CategoryMountPropagation  Category = "mount-propagation"
	CategoryVolumeDetails     Category = "volume-source-details"
	CategoryClaimTemplates    Category = "volume-claim-templates"
	CategoryOrdinals          Category = "statefulset-ordinals"
	CategoryImageDigests      Category = "runtime-image-digests"
	CategoryConfigMapContents Category = "configmap-contents"
	CategorySecretContents    Category = "secret-contents"
	CategoryHistory           Category = "historical-metrics"
)

// Exclusions returns every category left out for kind, in a stable order.
// The slice is the caller's own.
func Exclusions(kind Kind) []Category {
	out := []Category{
		CategoryGeneratedMetadata, CategoryLabels, CategoryScheduling, CategorySecurityContext, CategoryPodNetwork,
		CategoryPodLifecycle, CategoryPullSecrets, CategoryContainerPorts, CategoryContainerRuntime,
		CategoryDeviceClaims, CategoryMountPropagation, CategoryVolumeDetails, CategoryImageDigests,
		CategoryConfigMapContents, CategorySecretContents, CategoryHistory,
	}
	if kind.scalable() {
		out = append(out, CategoryHPA)
	}
	if kind == StatefulSet {
		out = append(out, CategoryClaimTemplates, CategoryOrdinals)
	}
	return out
}
