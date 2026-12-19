package main

import (
	"regexp"
	"strings"
)

// Credential reasons reported when part of a diagnostic sentence is withheld.
const (
	withheldPrivateKey = "private_key"
	withheldBoundary   = "credential_boundary_unclear"
)

// Recognized credentials are redacted; the surrounding sentence, hostnames,
// ports and resource identifiers are kept. When a sensitive value's extent cannot be
// determined, the rest of the line is withheld rather than guessed.
var (
	// Cookie headers may contain many values. Encoded separators can change
	// credential boundaries. Never decode such input into the displayed text.
	unclearField = regexp.MustCompile(
		`(?i)\b(?:(?:set-)?cookie2?|sharedaccesssignature|account[_-]?key)` +
			`[\\'"]*\s*[:=]|` +
			`\bauthorization(?:[\\'"]+\s*[:=]|\s*[:=]\s*[\\'"])|%[0-9a-f]{2}|` +
			`\\u00[0-9a-f]{2}|\bbasic\s+\S+`,
	)
	opaqueValue = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)
	pemBegin    = regexp.MustCompile(`-----BEGIN [A-Z ]*-----`)
	pemEnd      = regexp.MustCompile(`-----END [A-Z ]*-----`)

	urlUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s:@]*:[^@\s/]+@`)
	authHeader  = regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*[:=]\s*)(?:(bearer|basic|digest|token)\s+)?[^\s,;"')\]}]+`)
	bearerToken = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`)
	signedParam = regexp.MustCompile(`(?i)([?&][\w.-]*(?:sig|token|secret|pass|key|credential|auth)[\w.-]*=)[^&;\s"'<>]*`)
	tokenShapes = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bAKIA[0-9A-Z]{16}\b`)

	// name <sep> value, where the name contains a credential word.
	assignment = regexp.MustCompile(`(?i)(["']?[\w.-]*` +
		`(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|` +
		`access[_-]?key|credential|private[_-]?key)[\w.-]*["']?\s*[=:]\s*)`)
)

// redactDiagnosticText masks known patterns and reports why any fragment
// was withheld outright.
func redactDiagnosticText(text string) (string, []string) {
	var withheld []string
	if loc := pemBegin.FindStringIndex(text); loc != nil {
		rest := text[loc[1]:]
		after := ""
		if end := pemEnd.FindStringIndex(rest); end != nil {
			after = rest[end[1]:]
		}
		text = text[:loc[0]] + "[private key withheld]" + after
		withheld = append(withheld, withheldPrivateKey)
	}
	if loc := unclearField.FindStringIndex(text); loc != nil {
		start := loc[0]
		if text[start] == '%' || text[start] == '\\' {
			// The encoded delimiter may be inside a token, or after its value.
			start = strings.LastIndexAny(text[:start], " \t") + 1
		}
		text = text[:start] + "[WITHHELD]"
		withheld = append(withheld, withheldBoundary)
	}
	text = urlUserinfo.ReplaceAllString(text, "${1}[REDACTED]@")
	text = authHeader.ReplaceAllStringFunc(text, func(match string) string {
		parts := authHeader.FindStringSubmatch(match)
		scheme := ""
		if parts[2] != "" {
			scheme = parts[2] + " "
		}
		return parts[1] + scheme + "[REDACTED]"
	})
	text = bearerToken.ReplaceAllString(text, "${1} [REDACTED]")
	text = signedParam.ReplaceAllString(text, "${1}[REDACTED]")
	text = tokenShapes.ReplaceAllString(text, "[REDACTED]")
	text, unclear := redactAssignments(text)
	if unclear {
		withheld = append(withheld, withheldBoundary)
	}
	return opaqueValue.ReplaceAllStringFunc(text, redactOpaque), withheld
}

// redactAssignments replaces the value after each credential-named assignment. A
// quoted value is replaced whole; an unquoted one ends at whitespace or a common
// delimiter. A value that opens a quote or bracket it never closes has no known
// extent, so the remainder of the line is withheld.
func redactAssignments(text string) (string, bool) {
	var out strings.Builder
	unclear := false
	for {
		loc := assignment.FindStringIndex(text)
		if loc == nil {
			out.WriteString(text)
			return out.String(), unclear
		}
		out.WriteString(text[:loc[1]])
		rest := text[loc[1]:]
		consumed, withheld := credentialValue(rest)
		switch {
		case withheld:
			out.WriteString("[WITHHELD]")
			return out.String(), true
		case consumed == 0:
			// Nothing to redact (e.g. "token: " followed by end of line).
		default:
			out.WriteString(redactedValue(rest[:consumed]))
		}
		text = rest[consumed:]
	}
}

func redactedValue(value string) string {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
		return string(value[0]) + "[REDACTED]" + string(value[len(value)-1])
	}
	return "[REDACTED]"
}

// credentialValue returns how many bytes of rest belong to the value, or reports
// that the value's extent is unclear.
func credentialValue(rest string) (int, bool) {
	if rest == "" {
		return 0, false
	}
	if strings.HasPrefix(rest, "[REDACTED]") {
		return len("[REDACTED]"), false // already replaced by an earlier rule
	}
	switch rest[0] {
	case '"', '\'':
		for i := 1; i < len(rest); i++ {
			if rest[i] == '\\' {
				i++
				continue
			}
			if rest[i] == rest[0] {
				return i + 1, false
			}
		}
		return 0, true
	case '{', '[', '(':
		return 0, true
	case ' ', '\t':
		return 0, false
	}
	end := strings.IndexAny(rest, " \t,;&)}]\"'")
	if end < 0 {
		return len(rest), false
	}
	return end, false
}

// Mask long mixed-alphabet blobs, including unlabelled Base64. This is a
// heuristic. Ordinary exception class names and words should stay readable.
func redactOpaque(value string) string {
	if strings.HasSuffix(value, "=") || strings.Contains(value, "+") ||
		(strings.ContainsAny(value, "0123456789") && strings.ToLower(value) != value &&
			strings.ToUpper(value) != value) {
		return "[REDACTED]"
	}
	return value
}
