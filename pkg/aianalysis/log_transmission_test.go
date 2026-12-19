package aianalysis

import (
	"strings"
	"testing"
)

func TestParseLogTransmission(t *testing.T) {
	for _, input := range []string{"", " ", "off", "signals", "excerpts"} {
		if _, err := ParseLogTransmission(input); err != nil {
			t.Errorf("%q: %v", input, err)
		}
	}
	for _, input := range []string{"false", "EXCERPTS", "SYNTHETIC_SECRET"} {
		if _, err := ParseLogTransmission(input); err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
			t.Errorf("%q: expected safe rejection, got %v", input, err)
		}
	}
}

func TestLoadConfigLogTransmission(t *testing.T) {
	t.Setenv("OPSCART_AI_ENABLED", "false")
	t.Setenv("OPSCART_AI_LOG_TRANSMISSION", "SYNTHETIC_SECRET")
	if config, err := LoadConfigFromEnv(); err != nil || config.Enabled || config.LogTransmission != LogTransmissionOff {
		t.Fatalf("disabled AI config=%+v err=%v", config, err)
	}
	t.Setenv("OPSCART_AI_ENABLED", "true")
	if _, err := LoadConfigFromEnv(); err == nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
		t.Fatalf("invalid mode error=%v", err)
	}
	for _, mode := range []string{"", "off", "signals", "excerpts"} {
		t.Setenv("OPSCART_AI_LOG_TRANSMISSION", mode)
		config, err := LoadConfigFromEnv()
		if err != nil || config.LogTransmission != func() LogTransmission { parsed, _ := ParseLogTransmission(mode); return parsed }() {
			t.Fatalf("mode=%q config=%+v err=%v", mode, config, err)
		}
	}
}
