package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// kubeWording maps the fixed wording of Kubernetes and the container runtime
// to its condition; the first group, when there is one, names what it is
// about.
var kubeWording = []struct {
	re     *regexp.Regexp
	states investigation.KubeCondition
}{
	{regexp.MustCompile(`exec: "([^"\s]{1,120})"`), investigation.KubeCommandMissing},
	{regexp.MustCompile(`(?i)\bconfigmap "([a-z0-9][a-z0-9.-]{0,120})" not found`), investigation.KubeConfigMissing},
	{regexp.MustCompile(`(?i)\bsecret "([a-z0-9][a-z0-9.-]{0,120})" not found`), investigation.KubeSecretMissing},
	{regexp.MustCompile(`(?i)\bvolume "([a-z0-9][\w.-]{0,120})".{0,40}\balready (?:exclusively )?(?:attached|used)\b`), investigation.KubeVolumeAttached},
	{regexp.MustCompile(`(?i)\brunAsNonRoot\b`), investigation.KubeRootRefused},
}

// Explain sanitizes a message Kubernetes reports about a pod, as an
// application's reason is, and reads the condition it words.
func (s *Sanitizer) Explain(message string) investigation.KubeMessage {
	if strings.TrimSpace(message) == "" {
		return investigation.KubeMessage{}
	}
	text, truncated, changed, ok := s.Reason(message, investigation.MaxReason)
	if !ok {
		return investigation.KubeMessage{Reported: investigation.ReportedReason{State: investigation.ReasonWithheld}}
	}
	out := investigation.KubeMessage{Reported: investigation.ReportedReason{State: investigation.ReasonStated, Text: text,
		Truncated: truncated, Redacted: changed}}
	for _, w := range kubeWording {
		if m := w.re.FindStringSubmatch(text); m != nil {
			out.States = w.states
			if len(m) > 1 {
				out.Named = m[1]
			}
			break
		}
	}
	return out
}
