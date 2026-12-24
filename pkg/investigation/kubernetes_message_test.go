package investigation

import (
	"strings"
	"testing"
)

// A check names what Kubernetes named, says what each outcome means and
// never asks for a Secret's values.
func TestMessageCheck(t *testing.T) {
	for state, want := range map[KubeCondition][]string{
		KubeCommandMissing: {"/opt/kiln", "in image kiln:4", "If it is not there"},
		KubeConfigMissing:  {"ConfigMap /opt/kiln exists in namespace clay", "If it does not"},
		KubeSecretMissing:  {"Secret /opt/kiln exists in namespace clay", "Do not read or copy its values."},
		KubeVolumeAttached: {"volume /opt/kiln is still attached", "if it is gone"},
		KubeRootRefused:    {"runAsNonRoot", "if it only runs as root"},
	} {
		got := messageCheck(KubeMessage{States: state, Named: "/opt/kiln"}, "container app", "clay", "kiln:4")
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in %q", state, w, got)
			}
		}
	}
	if got := messageCheck(KubeMessage{Reported: ReportedReason{State: ReasonStated, Text: "clay ran out"}}, "container app", "clay", ""); got != "" {
		t.Errorf("an unknown message chose the check %q", got)
	}
}

func TestKubeMessageValidation(t *testing.T) {
	stated := ReportedReason{State: ReasonStated, Text: "x"}
	for name, tc := range map[string]struct {
		m  KubeMessage
		ok bool
	}{
		"none":              {KubeMessage{}, true},
		"message only":      {KubeMessage{Reported: stated}, true},
		"named":             {KubeMessage{Reported: stated, States: KubeSecretMissing, Named: "keys"}, true},
		"name is missing":   {KubeMessage{Reported: stated, States: KubeSecretMissing}, false},
		"unknown condition": {KubeMessage{Reported: stated, States: "other"}, false},
	} {
		if tc.m.valid() != tc.ok {
			t.Errorf("%s: valid %v", name, !tc.ok)
		}
	}
}
