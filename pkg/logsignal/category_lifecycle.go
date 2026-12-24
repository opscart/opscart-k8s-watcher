package logsignal

import (
	"bytes"
	"encoding/json"
	"regexp"
)

// These expressions only decide which fixed counter to increment. Captured
// text is never retained or returned.
var (
	applicationStarted = regexp.MustCompile(`\bstarted\s+[a-z][a-z0-9.$_-]*application\s+in\s+[0-9]+(?:\.[0-9]+)?\s+seconds?\b|\bapplication\s+started\s+successfully\b`)
	serverStarted      = regexp.MustCompile(`\b(?:server|tomcat|jetty|netty|undertow)\s+started\s+on\s+ports?\b`)
	readyForTraffic    = regexp.MustCompile(`\bready\s+to\s+accept\s+connections\b`)
	gracefulShutdown   = regexp.MustCompile(`\bgraceful\s+shutdown\b|\bshutting\s+down\s+gracefully\b`)
	severityField      = regexp.MustCompile(`(?:^|[\s,{])"?(?:level|severity|log_level|loglevel)"?\s*[=:]\s*"?(error|warn|warning|info|debug|trace|fatal|critical)"?(?:[\s,}]|$)`)
	severityPrefix     = regexp.MustCompile(`^\s*(?:\d{4}-\d{2}-\d{2}(?:[t ]\S+)?\s+|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+)?(?:\[[^]]+\]\s+)?\[?(error|warn|warning|info|debug|trace|fatal|critical)\]?(?:\s|$)`)
)

// lifecycle returns the startup and shutdown categories of one lowercased line.
func lifecycle(line []byte) []Category {
	var categories []Category
	if applicationStarted.Match(line) || readyForTraffic.Match(line) {
		categories = append(categories, ApplicationStartup)
	}
	if serverStarted.Match(line) {
		categories = append(categories, ServerStartup)
	}
	if gracefulShutdown.Match(line) {
		categories = append(categories, GracefulShutdown)
	}
	return categories
}

type severity uint8

const (
	severityUnknown severity = iota
	severityInformational
	severityWarning
	severityError
)

// structuredSeverity reads the severity a lowercased line declares in a JSON
// level field, a logfmt field before the message, or a leading level word.
func structuredSeverity(line []byte) severity {
	if bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) {
		var record struct {
			Level    string `json:"level"`
			Severity string `json:"severity"`
			LogLevel string `json:"log_level"`
		}
		if json.Unmarshal(line, &record) != nil {
			return severityUnknown
		}
		for _, level := range []string{record.Level, record.Severity, record.LogLevel} {
			if level != "" {
				return knownSeverity([]byte(level))
			}
		}
		return severityUnknown
	}
	// Logfmt message values can quote text such as "level=ERROR". Only
	// metadata before the message field is eligible as a severity source.
	for _, marker := range [][]byte{[]byte(" message="), []byte(" msg=")} {
		if index := bytes.Index(line, marker); index >= 0 {
			line = line[:index]
		}
	}
	match := severityField.FindSubmatch(line)
	if len(match) == 0 {
		match = severityPrefix.FindSubmatch(line)
	}
	if len(match) < 2 {
		return severityUnknown
	}
	return knownSeverity(match[1])
}

func knownSeverity(level []byte) severity {
	switch string(bytes.ToLower(level)) {
	case "error", "fatal", "critical":
		return severityError
	case "warn", "warning":
		return severityWarning
	default:
		return severityInformational
	}
}
