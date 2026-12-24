package investigation

// KubeMessage is the message Kubernetes reports with a waiting container, a
// failed start or a volume event: sanitized like an application's reason,
// attributed to Kubernetes, and present only in the request that read it.
// Diagnoses rest on the reason codes; the message says what to check.
type KubeMessage struct {
	Reported ReportedReason
	States   KubeCondition
	Named    string // the object, file or volume the condition is about, if named
}

// KubeCondition is a condition Kubernetes and the container runtime word in
// one fixed way.
type KubeCondition string

const (
	KubeOther          KubeCondition = ""
	KubeCommandMissing KubeCondition = "command_missing" // the runtime cannot start the file Named
	KubeConfigMissing  KubeCondition = "configmap_missing"
	KubeSecretMissing  KubeCondition = "secret_missing"
	KubeVolumeAttached KubeCondition = "volume_attached" // to another node
	KubeRootRefused    KubeCondition = "runs_as_root"    // against runAsNonRoot
)

func (m KubeMessage) valid() bool {
	switch m.States {
	case KubeCommandMissing, KubeConfigMissing, KubeSecretMissing:
		if m.Named == "" {
			return false
		}
	case KubeOther, KubeVolumeAttached, KubeRootRefused:
	default:
		return false
	}
	return m.Reported.valid() && validToken(m.Named)
}

// messageCheck is the check a message supports, or "" when it states no
// condition known here. subject is the container or pod it is about and
// image its image, when observed.
func messageCheck(m KubeMessage, subject, namespace, image string) string {
	image = prefixed(" ", image)
	switch m.States {
	case KubeCommandMissing:
		return "Check whether " + m.Named + ", the command Kubernetes could not start, exists and is executable in image" + image +
			". If it is not there, the image was built without it or another image is intended; if it is there under another path, " + subject +
			"'s command names the wrong one."
	case KubeConfigMissing, KubeSecretMissing:
		kind := "ConfigMap "
		if m.States == KubeSecretMissing {
			kind = "Secret "
		}
		return "Check whether " + kind + m.Named + " exists in namespace " + namespace +
			". If it does not, find what should have created it there; if a similar name exists, " + subject +
			"'s reference names the wrong one. Do not read or copy its values."
	case KubeVolumeAttached:
		volume := "the volume"
		if m.Named != "" {
			volume = "volume " + m.Named
		}
		return "Find the node " + volume + " is still attached to and the pod that uses it there. If that pod still runs, it holds the volume until it ends; " +
			"if it is gone, check why the volume was not detached from that node."
	case KubeRootRefused:
		return "Compare the user image" + image + " runs as with " + subject + "'s security context, which sets runAsNonRoot. If the image has a non-root user, " +
			"runAsUser has to name it; if it only runs as root, the image does not fit that policy."
	}
	return ""
}

// image is the image reference the container's specification names, if read.
func (cv *containerView) image() string {
	if cv.spec == nil {
		return ""
	}
	return cv.spec.Detail.Image
}
