package logsignal

import (
	"regexp"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// Exception chain reconstruction for JVM, .NET, Node.js and unknown
// runtimes that print "Type: message" exceptions. Links come only from
// explicit structure: the first exception of a report, then each one a
// cause marker ("Caused by:", "nested exception is", .NET "--->")
// introduces. Suppressed exceptions are kept out of the chain, and a second
// unmarked exception ends it, so independent traces are never joined.

// maxMessage bounds one exception's message, continuation lines included.
const maxMessage = 8192

type link struct {
	typ        string
	code       string // a code the head bracketed, as Node's "TypeError [ERR_X]:"
	msg        string // bounded; matched for features, never kept
	suppressed bool
	file       string // its first reported source frame
	line       int
	framed     bool // a frame line followed it
}

type chain struct {
	links  []link
	format investigation.FailureFormat
	code   string // an explicit code property, as Node's "code: 'ECONNREFUSED'"
	frames int
	stray  bool // a frame came before any exception
}

var (
	nestedCut  = regexp.MustCompile(`;?\s*nested exception is\s+`)
	innerIndex = regexp.MustCompile(`^\(Inner Exception #\d+\)\s*`)
	threadHead = regexp.MustCompile(`^Exception in thread "[^"]*"\s+`)

	jvmFrame    = regexp.MustCompile(`^at\s+[\w$.<>/~-]+\(([\w$.-]+\.(?:java|kt|scala|groovy|clj)):(\d+)\)$`)
	jvmBare     = regexp.MustCompile(`^at\s+[\w$.<>/~-]+\((?:Native Method|Unknown Source|[\w$.-]+\.(?:java|kt|scala|groovy|clj))\)$`)
	dotnetFrame = regexp.MustCompile(`^at\s+.+?\s+in\s+(.+):line\s+(\d+)$`)
	nodeFrame   = regexp.MustCompile(`^at\s+(?:.+?\s+\()?((?:file://)?(?:/|[A-Za-z]:\\|node:)[^()\s]*?):(\d+):\d+\)?(?:\s*\{)?$`)
	nodeCode    = regexp.MustCompile(`^code:\s*'?([A-Za-z0-9_]{2,64})'?,?$`)
)

// parseChain reconstructs the first exception chain of a report.
func parseChain(lines []string) chain {
	var c chain
	cur, object := -1, 0
	pending, ended := "", false
	add := func(l link, mode string) {
		if ended {
			return
		}
		if mode == "" && len(c.links) > 0 {
			ended = true // an unmarked exception is another report
			return
		}
		for i, prior := range c.links {
			if prior.typ == l.typ && !l.suppressed && !prior.suppressed {
				cur = i // a cause restated by a later "Caused by:"
				return
			}
		}
		l.suppressed = mode == "suppressed"
		c.links = append(c.links, l)
		cur = len(c.links) - 1
	}
	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if cause, ok := strings.CutPrefix(t, "[cause]: "); ok && object > 0 {
			// Node prints a nested cause as a property of the error object.
			if heads := splitHeads(strings.TrimSuffix(cause, " {")); len(heads) > 0 {
				c.format = investigation.FormatNode
				add(heads[0], "cause")
			}
		}
		if object > 0 {
			// The error object's properties are a dump: only its code is read.
			if m := nodeCode.FindStringSubmatch(t); m != nil && object == 1 && c.code == "" {
				c.code, c.format = m[1], investigation.FormatNode
			}
			object = max(object+strings.Count(t, "{")-strings.Count(t, "}"), 0)
			continue
		}
		if c.frame(t, cur) {
			if strings.HasSuffix(t, " {") {
				object = 1
			}
			continue
		}
		if m := nodeCode.FindStringSubmatch(t); m != nil {
			c.code, c.format = m[1], investigation.FormatNode
			continue
		}
		if head, ok := strings.CutSuffix(t, " {"); ok && throwableHead.MatchString(t) {
			t, object = head, 1
		}
		mode, rest := marker(t, &c)
		if mode == "end" {
			continue
		}
		if rest == "" && mode != "" {
			pending = mode
			continue
		}
		if mode == "" {
			mode, pending = pending, ""
		}
		var heads []link
		above := i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "at ")
		expected := mode != "" || rest != t || above || i > 0 && cur < 0 && reportSeverity(strings.TrimSpace(lines[0])) == severityError
		if h, ok := bareHead(rest, above); ok && expected && !throwableHead.MatchString(rest) {
			heads = []link{h}
		} else if i == 0 && mode == "" && !throwableHead.MatchString(rest) {
			// A log record's own message may carry the exception inline.
			if start, ok := inlineThrowable(rest); ok {
				heads = splitHeads(rest[start:])
			}
		} else {
			heads = splitHeads(rest)
		}
		if len(heads) == 0 {
			if cur >= 0 && !ended {
				// A message continued on its own line, perhaps naming its cause.
				parts := nestedCut.Split(rest, 2)
				c.links[cur].msg = bound(c.links[cur].msg + " " + parts[0])
				if len(parts) == 2 {
					c.format = orFormat(c.format, investigation.FormatJVM)
					for _, h := range splitHeads(parts[1]) {
						add(h, "cause")
					}
				}
			}
			continue
		}
		if last := len(c.links) - 1; mode == "" && last >= 0 && raw != t && strings.Contains(heads[0].typ, ".") &&
			(c.links[last].typ == "Error" || c.links[last].typ == "Exception") {
			mode = "cause" // an indented type under a launcher's own "Error:" line
		}
		if len(heads) > 1 {
			c.format = orFormat(c.format, investigation.FormatJVM) // "nested exception is" joins them
		}
		add(heads[0], mode)
		owner := cur
		for _, h := range heads[1:] {
			add(h, "cause")
		}
		if owner >= 0 {
			cur = owner // the frames that follow belong to the line's own exception
		}
	}
	return c
}

// marker strips a chain marker from a line and says what it introduces.
func marker(t string, c *chain) (mode, rest string) {
	switch {
	case strings.HasPrefix(t, "--- End of inner exception stack trace ---"):
		c.format = investigation.FormatDotNet
		return "end", ""
	case strings.HasPrefix(t, "Caused by:"):
		c.format = orFormat(c.format, investigation.FormatJVM)
		return "cause", strings.TrimSpace(strings.TrimPrefix(t, "Caused by:"))
	case strings.HasPrefix(t, "Suppressed:"):
		return "suppressed", strings.TrimSpace(strings.TrimPrefix(t, "Suppressed:"))
	case strings.HasPrefix(t, "nested exception is"):
		c.format = orFormat(c.format, investigation.FormatJVM)
		return "cause", strings.TrimSpace(strings.TrimPrefix(t, "nested exception is"))
	case strings.HasPrefix(t, "---> "):
		c.format = investigation.FormatDotNet
		return "cause", innerIndex.ReplaceAllString(strings.TrimPrefix(t, "---> "), "")
	case threadHead.MatchString(t):
		c.format = orFormat(c.format, investigation.FormatJVM)
		return "", threadHead.ReplaceAllString(t, "")
	case strings.HasPrefix(t, "Unhandled exception. "), strings.HasPrefix(t, "Unhandled Exception: "):
		c.format = investigation.FormatDotNet
		_, rest, _ := strings.Cut(t, " ")
		return "", strings.TrimSpace(rest[strings.IndexByte(rest, ' ')+1:])
	case strings.HasPrefix(t, "Uncaught "):
		return "", strings.TrimPrefix(t, "Uncaught ")
	}
	return "", t
}

// splitHeads reads "Type: message; nested exception is Type: message"
// into links. It returns nothing unless text starts with an exception.
func splitHeads(text string) []link {
	var out []link
	for _, part := range nestedCut.Split(text, -1) {
		m := throwableHead.FindStringSubmatchIndex(part)
		if m == nil {
			break
		}
		msg := part[m[1]:]
		if strings.Count(msg, "]") > strings.Count(msg, "[") {
			msg = strings.TrimSuffix(msg, "]")
		}
		l := link{typ: plainType(part[m[2]:m[3]]), msg: bound(strings.TrimSpace(msg))}
		if m[4] >= 0 {
			l.code = part[m[4]:m[5]]
		}
		out = append(out, l)
	}
	return out
}

// bareHead reads a head whose type has no conventional suffix, or the
// lower-case "error" some libraries print above their stack frames. The
// caller has established that an exception is expected there.
func bareHead(text string, above bool) (link, bool) {
	if msg, ok := strings.CutPrefix(text, "error: "); ok && above {
		return link{typ: "error", msg: bound(msg)}, true
	}
	m := typeHead.FindStringSubmatchIndex(text)
	if m == nil && above {
		m = compoundHead.FindStringSubmatchIndex(text)
	}
	if m == nil {
		return link{}, false
	}
	return link{typ: text[m[2]:m[3]], msg: bound(text[m[1]:])}, true
}

// plainType drops the qualification of a type that holds version numbers,
// as MSAL.NetCore.4.61.3 does.
func plainType(t string) string {
	for _, part := range strings.FieldsFunc(t, func(r rune) bool { return r == '.' || r == '+' }) {
		if part[0] >= '0' && part[0] <= '9' {
			return simpleName(t)
		}
	}
	return t
}

// frame records a stack frame line under the current link and the format
// it reveals; it reports whether the line was a frame.
func (c *chain) frame(t string, cur int) bool {
	if !strings.HasPrefix(t, "at ") && !strings.HasPrefix(t, "... ") {
		return false
	}
	c.frames++
	c.stray = c.stray || len(c.links) == 0
	file, line := "", ""
	switch {
	case jvmFrame.MatchString(t):
		m := jvmFrame.FindStringSubmatch(t)
		file, line = m[1], m[2]
		c.format = orFormat(c.format, investigation.FormatJVM)
	case jvmBare.MatchString(t), strings.HasPrefix(t, "... "):
		c.format = orFormat(c.format, investigation.FormatJVM)
	case dotnetFrame.MatchString(t):
		m := dotnetFrame.FindStringSubmatch(t)
		file, line = m[1], m[2]
		c.format = investigation.FormatDotNet
	case nodeFrame.MatchString(t):
		m := nodeFrame.FindStringSubmatch(t)
		c.format = investigation.FormatNode
		if !strings.HasPrefix(m[1], "node:") {
			file, line = m[1], m[2]
		}
	}
	if cur >= 0 && cur < len(c.links) {
		l := &c.links[cur]
		if l.file == "" && file != "" {
			l.file, l.line = sourceFile(file, line)
		}
		l.framed = true
	}
	return true
}

// main is the explicitly linked chain without suppressed exceptions.
func (c chain) main() []link {
	var out []link
	for _, l := range c.links {
		if !l.suppressed {
			out = append(out, l)
		}
	}
	return out
}

func orFormat(have, want investigation.FailureFormat) investigation.FailureFormat {
	if have != investigation.FormatUnknown {
		return have
	}
	return want
}

func bound(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxMessage {
		return s
	}
	// Cut at a space: the first half of a credential would no longer look
	// like one to the redactor.
	s = s[:maxMessage]
	return s[:strings.LastIndexByte(s, ' ')+1] + "…"
}
