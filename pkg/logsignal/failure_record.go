package logsignal

import (
	"context"
	"regexp"
	"strings"
	"time"
)

// Failure report segmentation. A report is one application log record and
// the lines that structurally continue it: indented lines, stack frames,
// cause and inner-exception markers, Python chain markers, Go goroutine
// stacks, and lines a previous line announced (a header ending in a colon,
// "Caused by:" alone). A line with its own log prefix always starts a new
// record, so unrelated reports are never joined. Nothing here reads what a
// message says.

// maxReportLines bounds the lines one report keeps for parsing. A longer
// report is partial: of what follows only the lines that say which exception
// it ends with are kept, at most maxEndLines of them. Python prints the
// exception last, and every runtime prints causes after the frames above them.
const (
	maxReportLines = 400
	maxEndLines    = 200
	aroundHead     = 6 // lines kept before and after such a line: its nearest frames
)

const (
	maxBannerLines = 24 // of a record whose message follows on plain lines
	maxTailLines   = 4  // plain lines after a traceback's exception line
)

// logLine is one examined line of a read.
type logLine struct {
	text    string // the record without the kubelet timestamp, indentation kept
	at      time.Time
	dated   bool // at is the kubelet time of the line
	claimed bool // a request record: never part of a report
	unclear bool // might report a token request, but cannot be read as one
	read    bool // part of a report that was read as a failure
	cut     bool // over-long or cut by the read limit: not examined
}

type report struct {
	first, last int      // line indexes, inclusive
	lines       []string // examined text, indentation kept
	recent      []string // the latest lines past maxReportLines that are not kept
	following   int      // lines still kept after an exception past maxReportLines
	partial     bool

	// segmentation state
	expectThrowable bool // a log record or crash location whose throwable may follow
	informational   bool // the record is logged at an informational level
	awaiting        bool // the previous line announced a continuation
	python          bool // inside a Python traceback, before its exception line
	pythonChain     bool // after a Python chain marker, awaiting the next traceback
	goStack         bool
	braces          int  // open object literal after a Node error
	banner          bool // an error record without a message, which follows on plain lines
	message         bool // the last line was an exception's message, before its frames
	tail            int  // plain lines that may still belong to a traceback's message
	labels          int  // labelled lines that may still belong to an exception
	details         []string
}

var (
	// appPrefix is a line's own log prefix: a date or time, a level word, a
	// klog header, a JSON object or leading logfmt metadata.
	appPrefix    = regexp.MustCompile(`^(?:\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}|\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s|[IWEF]\d{4} \d{2}:\d{2}:\d{2}|\[?(?:TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL|PANIC|ABORT)\]?(?:[\s:]|$)|(?i:(?:level|lvl|severity|time|ts|timestamp)=)|\{|(?:fail|crit|warn|info|dbug|trce): [\w.\x60+]+\[\d+\]$)`)
	frameStart   = regexp.MustCompile(`^(?:at\s+\S|\.\.\. \d+ (?:more|common frames omitted)$|created by \S)`)
	chainMarker  = regexp.MustCompile(`^(?:Caused by:|Suppressed:|nested exception is\b|---> |--- End of inner exception stack trace ---|\[CIRCULAR REFERENCE)`)
	pythonMarker = regexp.MustCompile(`^(?:During handling of the above exception|The above exception was the direct cause)`)
	pythonExcept = regexp.MustCompile(`^[A-Za-z_][\w.]*(?::\s|:?$)`)
	goroutine    = regexp.MustCompile(`^goroutine \d+ \[`)
	goCall       = regexp.MustCompile(`^[\w./*()\[\]{}\-]+\(.*\)$`)
	// crashLocation is the source location Node prints above an uncaught error.
	crashLocation = regexp.MustCompile(`^(?:node:[\w/]+|(?:file://)?/\S+|[A-Za-z]:\\\S+):\d+$`)
	// throwableHead is an exception at the start of a line: a type whose
	// name ends with a conventional suffix, optionally qualified, then a
	// colon, a bracketed or numeric code or the end of the line.
	throwableHead = regexp.MustCompile(`^\[?((?:[\w$]+[.+])*(?:[A-Z][\w$]*)?(?:Exception|Error|Failure|Fault|Rejection))(?:\s\[([A-Z][A-Z0-9_]+)\])?(?:\s\((?:0x[0-9A-Fa-f]{1,8}|\d{1,6})\))?(?:\s?:\s|:$|\]|$)`)
	// typeHead is a qualified type without a conventional suffix. It is an
	// exception only where the structure expects one: after a cause marker,
	// under an error record or above a stack frame.
	typeHead = regexp.MustCompile(`^((?:[A-Za-z_$][\w$]*[.+])+[A-Z][\w$]*)(?::\s|:$|$)`)
	// compoundHead is an unqualified compound type name with a message, as
	// Node prints for an error class of any name. It is an exception only
	// directly above a stack frame.
	compoundHead = regexp.MustCompile(`^([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+):\s`)
	// qualifiedHead is an exception inside a log message: a qualified type,
	// or any type followed by a colon.
	qualifiedHead = regexp.MustCompile(`(?:^|[\s:;(\[])((?:[a-zA-Z_$][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error|Failure|Fault))(?::\s|:$|;|$)`)
	colonHead     = regexp.MustCompile(`(?:^|[\s:\]])((?:[A-Za-z_$][\w$]*[.+])*(?:[A-Z][\w$]*)?(?:Exception|Error|Failure|Fault))(?::\s|:$)`)
)

// runtimeStart reports a line that the runtime itself starts a report with.
func runtimeStart(t string) bool {
	for _, p := range []string{"Traceback (most recent call last):", "panic: ", "fatal error: ", `Exception in thread "`,
		"Unhandled exception.", "Unhandled Exception:", "Uncaught ", "PHP Fatal error: ", "thread '"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// inlineThrowable is where an exception starts inside a log record's own
// message, if it carries one.
func inlineThrowable(t string) (int, bool) {
	if !strings.Contains(t, "Exception") && !strings.Contains(t, "Error") && !strings.Contains(t, "Failure") &&
		!strings.Contains(t, "Fault") {
		return -1, false // every exception head ends with one of these words
	}
	best := -1
	for _, re := range []*regexp.Regexp{qualifiedHead, colonHead} {
		if m := re.FindStringSubmatchIndex(t); m != nil && (best < 0 || m[2] < best) {
			best = m[2]
		}
	}
	return best, best >= 0
}

// lineTime is a date and time alone before a line's text, as some log
// shippers and runtimes print before every line of a stack trace.
var lineTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})? ?`)

// segment groups the examined lines into reports in line order. The first
// report of a read that starts inside a stack trace is partial: its head
// was before the read. It stops early when ctx is done.
func segment(ctx context.Context, lines []logLine) []*report {
	var out []*report
	var cur *report
	for i, l := range lines {
		if ctx.Err() != nil {
			return out
		}
		if l.claimed || l.cut {
			if cur != nil && l.cut {
				cur.partial = true
			}
			cur = nil
			continue
		}
		t := strings.TrimSpace(l.text)
		if t == "" {
			if cur != nil {
				cur.awaiting = cur.awaiting || cur.pythonChain
			}
			continue
		}
		if cur != nil && cur.labels > 0 && !appPrefix.MatchString(t) && detailOf(l.text, t) {
			cur.detail(i, t)
			continue
		}
		alone := cur != nil && cur.informational && !cur.awaiting && (detached(lines[i:]) || cur.first == cur.last && nodeError(cur.lines[0], lines[i:]))
		if cur != nil && !alone && (cur.continues(l.text, t) || cur.message && messageLine(lines[i:])) {
			cur.add(i, l.text, t)
			continue
		}
		if raw, ok := cur.timedContinuation(l.text); ok && !alone {
			cur.add(i, raw, strings.TrimSpace(raw))
			continue
		}
		cur = &report{first: i, last: i, partial: len(out) == 0 && headless(l.text, t)}
		_, inline := inlineThrowable(t)
		// A JSON record carries its exception in its own fields.
		cur.expectThrowable = (appPrefix.MatchString(t) && !inline && t[0] != '{') || crashLocation.MatchString(t)
		sev := headerSeverity(t)
		cur.informational = sev == severityInformational
		cur.banner = sev == severityError && t[0] != '{' && recordBody(t) == ""
		cur.add(i, l.text, t)
		out = append(out, cur)
	}
	return out
}

// messageLine reports a line that continues an exception's message: plain
// text with the stack frames of the same exception a few lines below.
func messageLine(lines []logLine) bool {
	for i, l := range lines[:min(len(lines), maxTailLines+1)] {
		t := strings.TrimSpace(l.text)
		switch {
		case l.claimed || l.cut || appPrefix.MatchString(t) || runtimeStart(t) || throwableHead.MatchString(t):
			return false
		case frameStart.MatchString(t):
			return i > 0
		}
	}
	return false
}

// headless reports a line that can only continue a report: a frame, a
// cause marker or an indented line.
func headless(raw, t string) bool {
	return raw[0] == ' ' || raw[0] == '\t' || frameStart.MatchString(t) || chainMarker.MatchString(t)
}

// timedContinuation returns the text of a line that is a timestamp followed
// by a structural continuation of the report: a frame, a cause marker, an
// indented line, a traceback line or an announced exception. Its timestamp
// alone does not make it a new record.
func (r *report) timedContinuation(raw string) (string, bool) {
	m := lineTime.FindStringIndex(raw)
	if r == nil || m == nil || m[1] == len(raw) {
		return "", false
	}
	text := raw[m[1]:]
	t := strings.TrimSpace(text)
	if t == "" || appPrefix.MatchString(t) {
		return "", false
	}
	switch {
	case text[0] == ' ' || text[0] == '\t', frameStart.MatchString(t), chainMarker.MatchString(t), pythonMarker.MatchString(t):
	case strings.HasPrefix(t, "Traceback (most recent call last):") && (r.pythonChain || r.expectThrowable && !r.informational):
	case r.python && pythonExcept.MatchString(t):
	case r.expectThrowable && throwableHead.MatchString(t):
	default:
		return "", false
	}
	return text, true
}

// continues reports whether a line extends the report.
func (r *report) continues(raw, t string) bool {
	traceback := strings.HasPrefix(t, "Traceback (most recent call last):")
	switch {
	case traceback && (r.pythonChain || (r.expectThrowable && !r.python && !r.informational)):
		return true // a traceback after an informational record is an uncaught crash, not its detail
	case appPrefix.MatchString(t) || runtimeStart(t):
		return false
	case raw[0] == ' ' || raw[0] == '\t':
		return true
	case frameStart.MatchString(t), chainMarker.MatchString(t), pythonMarker.MatchString(t):
		return true
	case r.goStack && (goroutine.MatchString(t) || goCall.MatchString(t) || strings.HasPrefix(t, "[")):
		return true
	case r.braces > 0 && strings.HasPrefix(t, "}"):
		return true
	case r.awaiting, r.banner && len(r.lines) < maxBannerLines,
		r.tail > 0 && !throwableHead.MatchString(t) && !typeHead.MatchString(t) && !programPrefix.MatchString(t) && !carriesOn.MatchString(t):
		return true
	case r.python && pythonExcept.MatchString(t):
		return true
	case r.expectThrowable && (throwableHead.MatchString(t) || !r.informational && typeHead.MatchString(t)):
		return true
	}
	return false
}

// detail keeps a labelled line apart from the exception's message.
func (r *report) detail(i int, t string) {
	r.last = i
	r.labels--
	r.tail = max(r.tail-1, 0)
	r.details = append(r.details, t)
}

// keep stores a line. head says that it starts, ends or links an exception.
func (r *report) keep(raw string, head bool) {
	switch {
	case len(r.lines) < maxReportLines:
		r.lines = append(r.lines, raw)
		return
	case len(r.lines) >= maxReportLines+maxEndLines:
	case head:
		r.lines = append(append(r.lines, r.recent...), raw)
		r.recent, r.following = r.recent[:0], aroundHead
	case r.following > 0:
		r.lines = append(r.lines, raw)
		r.following--
	default:
		if len(r.recent) == aroundHead {
			r.recent = append(r.recent[:0], r.recent[1:]...)
		}
		r.recent = append(r.recent, raw)
	}
	r.partial = true
}

func (r *report) add(i int, raw, t string) {
	r.last = i
	exception := throwableHead.MatchString(t) || r.python && raw[0] != ' ' && raw[0] != '\t' && pythonExcept.MatchString(t)
	switch {
	case exception:
		r.labels = maxDetailLines
	case frameStart.MatchString(t), pythonMarker.MatchString(t):
		r.labels = 0
	}
	r.tail = max(r.tail-1, 0)
	r.message = throwableHead.MatchString(t) || chainMarker.MatchString(t) || r.message && !frameStart.MatchString(t)
	r.keep(raw, exception || chainMarker.MatchString(t) || pythonMarker.MatchString(t) || strings.HasPrefix(t, "Traceback (most recent call last):"))
	switch {
	case strings.HasPrefix(t, "Traceback (most recent call last):"):
		r.python, r.pythonChain, r.expectThrowable = true, false, false
	case pythonMarker.MatchString(t):
		r.pythonChain = true
	case r.python && raw[0] != ' ' && raw[0] != '\t' && pythonExcept.MatchString(t):
		r.python, r.tail = false, maxTailLines
	case strings.HasPrefix(t, "panic: ") || strings.HasPrefix(t, "fatal error: ") || goroutine.MatchString(t):
		r.goStack = true
	case throwableHead.MatchString(t), r.expectThrowable && r.last > r.first && typeHead.MatchString(t):
		r.expectThrowable = false
	}
	r.braces += strings.Count(t, "{") - strings.Count(t, "}")
	r.braces = max(r.braces, 0)
	r.awaiting = !frameStart.MatchString(t) && !r.python &&
		(strings.HasSuffix(t, ":") || strings.HasSuffix(t, ";") || strings.HasSuffix(t, "nested exception is"))
}
