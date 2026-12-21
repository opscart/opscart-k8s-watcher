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

const maxMessage = 2048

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
}

var (
	nestedCut  = regexp.MustCompile(`;?\s*nested exception is\s+`)
	innerIndex = regexp.MustCompile(`^\(Inner Exception #\d+\)\s*`)
	threadHead = regexp.MustCompile(`^Exception in thread "[^"]*"\s+`)

	jvmFrame    = regexp.MustCompile(`^at\s+[\w$.<>/~-]+\(([\w$.-]+\.(?:java|kt|scala|groovy|clj)):(\d+)\)$`)
	jvmBare     = regexp.MustCompile(`^at\s+[\w$.<>/~-]+\((?:Native Method|Unknown Source|[\w$.-]+\.(?:java|kt|scala|groovy|clj))\)$`)
	dotnetFrame = regexp.MustCompile(`^at\s+.+?\s+in\s+(.+):line\s+(\d+)$`)
	nodeFrame   = regexp.MustCompile(`^at\s+(?:.+?\s+\()?((?:file://)?(?:/|[A-Za-z]:\\|node:)[^()\s]*?):(\d+):\d+\)?(?:\s*\{)?$`)
	nodeCode    = regexp.MustCompile(`^code:\s*'([A-Z][A-Z0-9_]+)',?$`)
)

// parseChain reconstructs the first exception chain of a report.
func parseChain(lines []string) chain {
	var c chain
	cur := -1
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
		if c.frame(t, cur) {
			continue
		}
		if m := nodeCode.FindStringSubmatch(t); m != nil {
			c.code, c.format = m[1], investigation.FormatNode
			continue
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
		if i == 0 && mode == "" && !throwableHead.MatchString(rest) {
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
		l := link{typ: part[m[2]:m[3]], msg: bound(strings.TrimSpace(strings.TrimSuffix(part[m[1]:], "]")))}
		if m[4] >= 0 {
			l.code = part[m[4]:m[5]]
		}
		out = append(out, l)
	}
	return out
}

// frame records a stack frame line under the current link and the format
// it reveals; it reports whether the line was a frame.
func (c *chain) frame(t string, cur int) bool {
	if !strings.HasPrefix(t, "at ") && !strings.HasPrefix(t, "... ") {
		return false
	}
	c.frames++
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
	if len(s) > maxMessage {
		return s[:maxMessage]
	}
	return s
}
