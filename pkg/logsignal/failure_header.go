package logsignal

import (
	"regexp"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Report headers and details whose layout the shared readers do not parse:
// loggers and runtimes that put the level or the marker in a form of their
// own, exceptions printed alone, and the labelled lines under an exception.
// They are read for recognition only. The excerpt that may leave the
// cluster keeps judging a line by reportSeverity.

var (
	// levelLogger is "ERROR:package.module:message", the default layout of
	// Python's logging module.
	levelLogger = regexp.MustCompile(`^(DEBUG|INFO|WARNING|ERROR|CRITICAL):([A-Za-z_][\w.-]{0,79}):(.*)$`)
	// rejection is Node's report of a promise rejection nobody handled. Its
	// second line only explains the mechanism.
	rejection     = regexp.MustCompile(`^\(node:\d+\) UnhandledPromiseRejectionWarning: (.+)$`)
	rejectionHelp = regexp.MustCompile(`^Unhandled promise rejection\b`)
	// detailLine is a labelled line under an exception, as "Status: 403".
	detailLine = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*(?:[ _-][A-Za-z0-9]+){0,2}:\s*\S`)
	detailCode = regexp.MustCompile(`^(?i:error[ _-]?code|code)\s*:\s*([A-Za-z0-9_-]{2,64})$`)
)

// maxDetailLines bounds the labelled lines read under one exception.
const maxDetailLines = 12

// plainHeader rewrites a header of such a layout as the readers know it:
// "ERROR message" or "Uncaught Type: message".
func plainHeader(header string) (string, bool) {
	if m := levelLogger.FindStringSubmatch(header); m != nil {
		return strings.TrimSpace(m[1] + " " + strings.TrimSpace(m[3])), true
	}
	if m := rejection.FindStringSubmatch(header); m != nil && !rejectionHelp.MatchString(m[1]) {
		return "Uncaught " + m[1], true
	}
	return header, false
}

// headerSeverity is reportSeverity for every layout plainHeader knows.
func headerSeverity(header string) severity {
	header, _ = plainHeader(header)
	return reportSeverity(header)
}

// plainReport is a report whose header plainHeader rewrote.
func plainReport(lines []string) ([]string, bool) {
	header, ok := plainHeader(strings.TrimSpace(lines[0]))
	if !ok {
		return lines, false
	}
	lines = slices.Clone(lines)
	lines[0] = header
	return lines, true
}

// rejectedValue reads an unhandled rejection whose reason is no exception.
func rejectedValue(header string) (failure, bool) {
	value, ok := strings.CutPrefix(header, "Uncaught ")
	if !ok || !explains(value, "") {
		return failure{}, false
	}
	f, _ := recordFailure(value, true)
	f.uncaught, f.format = true, investigation.FormatNode
	return f, true
}

// detached reports an exception line that is no detail of the record above
// it: nothing announced it and no stack frame or cause follows it. A logger
// that prints a record's exception prints its trace too; a line without one
// was printed by the program itself.
func detached(lines []logLine) bool {
	t := strings.TrimSpace(lines[0].text)
	if !throwableHead.MatchString(t) || lines[0].text[0] == ' ' || lines[0].text[0] == '\t' {
		return false
	}
	for _, l := range lines[1:min(len(lines), maxTailLines+2)] {
		t := strings.TrimSpace(l.text)
		switch {
		case t == "":
			continue
		case l.cut, frameStart.MatchString(t), chainMarker.MatchString(t):
			return false
		}
		return l.claimed || l.text[0] != ' ' && l.text[0] != '\t'
	}
	return true
}

// detailOf reports a line that labels a detail of the exception above it.
func detailOf(raw, t string) bool {
	return raw[0] != ' ' && raw[0] != '\t' && detailLine.MatchString(t) && !throwableHead.MatchString(t) && !attempt.MatchString(t)
}

// detailedCode is the error code that a report's labelled lines state.
func detailedCode(details []string) string {
	for _, d := range details {
		if m := detailCode.FindStringSubmatch(maskMessage(d)); m != nil {
			if c := errorLabel(m[1]); c != "" {
				return c
			}
		}
	}
	return ""
}
