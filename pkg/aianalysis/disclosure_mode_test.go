package aianalysis

import (
	"strings"
	"testing"
)

func TestDisclosureModeConfiguration(t *testing.T) {
	t.Setenv("OPSCART_AI_ENABLED", "true")
	for value, want := range map[string]DisclosureMode{"": DisclosureStrict, "strict": DisclosureStrict, " balanced ": DisclosureBalanced} {
		t.Setenv("OPSCART_AI_DISCLOSURE_MODE", value)
		if config, err := LoadConfigFromEnv(); err != nil || config.DisclosureMode != want {
			t.Errorf("%q: %v, %v", value, config.DisclosureMode, err)
		}
	}
	for _, value := range []string{"Balanced", "true", "partial", "strict,balanced", "off"} {
		t.Setenv("OPSCART_AI_DISCLOSURE_MODE", value)
		config, err := LoadConfigFromEnv()
		if err == nil || !strings.Contains(err.Error(), "OPSCART_AI_DISCLOSURE_MODE: use strict or balanced") || config.Enabled || config.DisclosureMode != DisclosureStrict {
			t.Errorf("%q: %+v, %v", value, config, err)
		}
		if mode, _ := ParseDisclosureMode(value); mode != DisclosureStrict {
			t.Errorf("%q gives %v", value, mode)
		}
	}
}
