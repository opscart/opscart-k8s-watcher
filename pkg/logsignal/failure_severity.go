package logsignal

import "strings"

// The severity a report's first line declares, wherever its logger puts it.

// reportSeverity is the severity a report's header declares, including the
// klog and Go standard logger headers the shared reader does not parse.
func reportSeverity(header string) severity {
	if m := netConsole.FindStringSubmatch(header); m != nil {
		return failureLevel(map[string]string{"fail": "error", "crit": "fatal", "warn": "warn"}[m[1]])
	}
	if alarm.MatchString(header) {
		return severityError
	}
	if m := klogHeader.FindStringSubmatch(header); m != nil {
		switch m[1] {
		case "E", "F":
			return severityError
		case "W":
			return severityWarning
		}
		return severityInformational
	}
	undated := header
	if at := slashDate.FindStringIndex(header); at != nil {
		undated = header[at[1]:]
	}
	if sev := structuredSeverity([]byte(strings.ToLower(undated))); sev != severityUnknown {
		return sev
	}
	return leadSeverity(header)
}

// leadSeverity is the level that stands alone among the pieces before a
// message, wherever a logger puts it: "[time][1][critical][main]",
// "[App] 1 - ERROR [Handler]", "tool: fatal: ...".
func leadSeverity(header string) severity {
	if header == "" || header[0] == '{' {
		return severityUnknown
	}
	body, named := header, false
	for range 8 {
		loc := recordLead.FindStringIndex(body)
		if loc == nil {
			if at := programPrefix.FindStringIndex(body); at != nil && !named {
				body, named = body[at[1]:], true
				continue
			}
			break
		}
		for piece := range strings.FieldsFuncSeq(body[:loc[1]], func(r rune) bool { return strings.ContainsRune("[]: \t", r) }) {
			if level, ok := levelNames[strings.ToLower(piece)]; ok && len(piece) > 1 {
				return level
			}
		}
		body = body[loc[1]:]
	}
	return severityUnknown
}
