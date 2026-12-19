package aianalysis

import (
	"errors"
	"strings"
)

// LogTransmission is the maximum log-derived evidence a process may send.
// Its zero value denies all log transmission.
type LogTransmission string

const (
	LogTransmissionOff      LogTransmission = ""
	LogTransmissionSignals  LogTransmission = "signals"
	LogTransmissionExcerpts LogTransmission = "excerpts"
)

func ParseLogTransmission(value string) (LogTransmission, error) {
	switch strings.TrimSpace(value) {
	case "", "off":
		return LogTransmissionOff, nil
	case "signals":
		return LogTransmissionSignals, nil
	case "excerpts":
		return LogTransmissionExcerpts, nil
	default:
		return LogTransmissionOff, errors.New("invalid OPSCART_AI_LOG_TRANSMISSION: use off, signals, or excerpts")
	}
}
