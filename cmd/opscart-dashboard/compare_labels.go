package main

import (
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/clusterstate"
	"github.com/opscart/opscart-k8s-watcher/pkg/compare"
)

// compareFieldWords replaces a field ID's words where splitting them on "_"
// does not read well. Every other label is derived from the ID.
var compareFieldWords = map[compare.FieldID]string{
	compare.FieldScalingReplicas:          "Replicas",
	compare.FieldScalingMode:              "Scaling mode",
	compare.FieldImageTag:                 "Image tag",
	compare.FieldImageRegistry:            "Image registry",
	compare.FieldImageRepository:          "Image repository",
	compare.FieldImageDigest:              "Image digest",
	compare.FieldImageReference:           "Image reference",
	compare.FieldImagePullPolicy:          "Image pull policy",
	compare.FieldRequestCPU:               "CPU request",
	compare.FieldRequestMemory:            "Memory request",
	compare.FieldRequestEphemeral:         "Ephemeral storage request",
	compare.FieldRequestOther:             "Other resource request",
	compare.FieldLimitCPU:                 "CPU limit",
	compare.FieldLimitMemory:              "Memory limit",
	compare.FieldLimitEphemeral:           "Ephemeral storage limit",
	compare.FieldLimitOther:               "Other resource limit",
	compare.FieldProbeHTTPPath:            "path",
	compare.FieldProbeHTTPQuery:           "query",
	compare.FieldProbeHTTPScheme:          "scheme",
	compare.FieldProbeHTTPHeader:          "header",
	compare.FieldProbeHTTPHeaderValue:     "header value",
	compare.FieldProbeExecCommand:         "command",
	compare.FieldProbeGRPCService:         "gRPC service",
	compare.FieldEnvValue:                 "Env value",
	compare.FieldEnvConfigMapName:         "Env ConfigMap name",
	compare.FieldEnvConfigMapKey:          "Env ConfigMap key",
	compare.FieldEnvSecretName:            "Env Secret name",
	compare.FieldEnvSecretKey:             "Env Secret key",
	compare.FieldEnvFromSource:            "envFrom source",
	compare.FieldEnvFromOptional:          "envFrom optional",
	compare.FieldEnvFromOrder:             "envFrom order",
	compare.FieldStrategyType:             "Deployment strategy",
	compare.FieldPodServiceAccount:        "Service account",
	compare.FieldPodAutomountToken:        "Automount token",
	compare.FieldVolumeConfigMapName:      "Volume ConfigMap name",
	compare.FieldVolumePVCClaim:           "Volume claim name",
	compare.FieldStrategyProgressDeadline: "Progress deadline (s)",
}

// compareFieldLabel names a field. A probe field also names its probe.
func compareFieldLabel(id compare.FieldID, probe string) string {
	words, ok := compareFieldWords[id]
	if !ok {
		_, rest, _ := strings.Cut(string(id), ".")
		words = strings.ReplaceAll(strings.ReplaceAll(rest, ".", " "), "_", " ")
		switch group, _, _ := strings.Cut(string(id), "."); group {
		case "container", "env", "volume", "mount":
			words = group + " " + words
		}
	}
	if strings.HasPrefix(string(id), "probe.") {
		if probe == "" {
			probe = "probe"
		}
		words = probe + " " + words
	}
	return upperFirst(words)
}

func upperFirst(s string) string {
	if s == "" || strings.HasPrefix(s, "envFrom") || strings.HasPrefix(s, "gRPC") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// compareGroups are the headings of a row's details, in display order.
var compareGroups = []string{"Images and containers", "Resources", "Environment and references", "Probes",
	"Volumes and mounts", "Scaling", "Deployment strategy", "Pod settings"}

func compareGroup(id compare.FieldID) string {
	switch group, _, _ := strings.Cut(string(id), "."); group {
	case "image", "container":
		return compareGroups[0]
	case "resources":
		return compareGroups[1]
	case "env", "env_from":
		return compareGroups[2]
	case "probe":
		return compareGroups[3]
	case "volume", "mount":
		return compareGroups[4]
	case "scaling":
		return compareGroups[5]
	case "strategy", "statefulset":
		return compareGroups[6]
	}
	return compareGroups[7]
}

// compareLocation says where a field is, without the probe, which the label
// names.
func compareLocation(at compare.Location) string {
	var parts []string
	if at.Container != "" {
		kind := "container"
		if at.ContainerType == compare.ContainerInit {
			kind = "init container"
		} else if at.ContainerType == compare.ContainerSidecar {
			kind = "sidecar"
		}
		parts = append(parts, kind+" "+at.Container)
	}
	for _, s := range []string{at.Item, at.Key} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " · ")
}

var compareReasonText = map[compare.Reason]string{
	compare.ReasonReferenceNotCurrent:          "The reference inventory of this kind is not current",
	compare.ReasonTargetNotCurrent:             "The target inventory of this kind is not current",
	compare.ReasonDuplicateIdentity:            "Several workloads have this identity, so none is compared",
	compare.ReasonReferenceNamespaceNotFound:   "Reference namespace not found",
	compare.ReasonTargetNamespaceNotFound:      "Target namespace not found",
	compare.ReasonReferenceNamespaceUnverified: "Reference namespace unverified",
	compare.ReasonTargetNamespaceUnverified:    "Target namespace unverified",
	compare.ReasonDuplicateNames:               "A name is declared several times with an unclear effect",
	compare.ReasonUnrecognized:                 "This version cannot read the type used",
	compare.ReasonHPANotCurrent:                "The autoscaler inventory is not current",
	compare.ReasonHPAAmbiguous:                 "The autoscaler association is ambiguous",
}

func reasonText(r compare.Reason) string {
	if text, ok := compareReasonText[r]; ok {
		return text
	}
	return string(r)
}

func availabilityLabel(a clusterstate.Availability) string {
	switch a {
	case clusterstate.AvailabilityCurrent:
		return "current"
	case clusterstate.AvailabilityRecovering:
		return "recovering"
	case clusterstate.AvailabilityStale:
		return "stale"
	case clusterstate.AvailabilityPending:
		return "still loading"
	case clusterstate.AvailabilityUnavailable:
		return "unavailable"
	case clusterstate.AvailabilityNotCollected:
		return "not collected"
	case compare.AvailabilityNoSnapshot:
		return "not loaded"
	}
	return "unknown"
}

func failureText(f clusterstate.Failure) string {
	switch f {
	case clusterstate.FailureNone:
		return ""
	case clusterstate.FailureCredential:
		return "Credential unavailable"
	case clusterstate.FailureAuthentication:
		return "Authentication failed"
	case clusterstate.FailurePermission:
		return "Access denied"
	case clusterstate.FailureUnreachable:
		return "Cluster unreachable"
	}
	return "Synchronization incomplete"
}

// availabilityAdvice says what the operator can do about an inventory that is
// not current.
func availabilityAdvice(a clusterstate.Availability, f clusterstate.Failure) string {
	switch {
	case f == clusterstate.FailurePermission:
		return "Grant the dashboard's identity get, list and watch on this resource."
	case f == clusterstate.FailureCredential || f == clusterstate.FailureAuthentication:
		return "Check the credential the dashboard uses for this cluster."
	case f == clusterstate.FailureUnreachable:
		return "Check that the dashboard can reach the cluster's API server."
	case a == clusterstate.AvailabilityRecovering || a == clusterstate.AvailabilityPending:
		return "Wait a moment, then select Refresh."
	}
	return "Check the cluster's state on Diagnostics, then select Refresh."
}
