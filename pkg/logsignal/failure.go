package logsignal

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// General application failure extraction. A read is segmented into reports
// (failure_record.go); each report is read by its structure as a Python
// traceback, a Go panic, a structured record, an exception chain or an
// error record that states a failure; reports of the same underlying
// failure are merged; and each is converted into one
// investigation.CodeApplicationFailure observation. No exception, library
// or service is known by name: an unseen exception is read exactly like a
// familiar one. Message text is matched for generic features and dropped.

// MaxFailures bounds the distinct failures one read yields: the earliest
// and the latest half are kept, and the rest are counted as omitted.
const MaxFailures = 8

// failure is one report being read. selected is the message of the
// selected exception and context the messages of the whole report; both
// are discarded once its features are read.
type failure struct {
	format    investigation.FailureFormat
	kind      investigation.FailureKind
	exception string
	outer     string
	chain     int
	operation string
	code      string
	file      string
	line      int
	uncaught  bool
	warning   bool
	partial   bool
	selected  string
	context   []string

	first, end  int // first line of its first report; line after its latest report
	at          time.Time
	dated       bool
	count       int
	phase       investigation.FailurePhase
	disposition investigation.FailureDisposition
	words       map[string]bool // content words of its messages, to relate a recovery
}

// recovery is a report that is not a failure and states success, kept
// for relating it to an earlier failure.
type recovery struct {
	first int
	words map[string]bool
}

// extractFailures reads the failures in lines, in order of their first
// report. omitted counts distinct failures beyond MaxFailures.
//
// The phase is startup only on positive evidence: the report says the
// application failed to start, or the log shows the application starting
// and not yet started. A read that begins after startup shows neither, so a
// runtime "failed to initialize" is not called a startup failure.
func extractFailures(lines []logLine) (out []failure, omitted int) {
	starting, started, stopping := false, false, false
	index := map[string]int{}
	var recoveries []recovery
	for _, r := range segment(lines) {
		f, ok := readReport(r.lines)
		if !ok {
			header := strings.ToLower(strings.TrimSpace(r.lines[0]))
			done := len(lifecycle([]byte(header))) > 0 && !gracefulShutdown.MatchString(header) || startupDone.MatchString(header)
			started = started || done
			starting = starting || !done && startingText.MatchString(header)
			stopping = stopping || shutdownMarker.MatchString(header) || gracefulShutdown.MatchString(header)
			if recoveryText.MatchString(header) && !stopping {
				recoveries = append(recoveries, recovery{first: r.first, words: contentWords(header)})
			}
			continue
		}
		text := strings.ToLower(strings.TrimSpace(r.lines[0]) + " " + strings.Join(f.context, " "))
		switch {
		case stopping || shutdownText.MatchString(text):
			f.phase = investigation.PhaseShutdown
		case !started && (startupStatement.MatchString(text) || starting):
			f.phase = investigation.PhaseStartup
		}
		switch {
		case simulatedRE.MatchString(text):
			f.disposition = investigation.DispositionSimulated
		case handledText.MatchString(text):
			f.disposition = investigation.DispositionHandled
		}
		f.first, f.end, f.count, f.partial = r.first, r.last+1, 1, f.partial || r.partial
		f.at, f.dated = lines[r.first].at, lines[r.first].dated
		f.words = contentWords(text)
		key := f.key()
		if i, seen := index[key]; seen {
			out[i].merge(f)
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}
	for i := range out {
		out[i].recover(recoveries)
	}
	if len(out) > MaxFailures {
		omitted = len(out) - MaxFailures
		out = append(out[:MaxFailures/2:MaxFailures/2], out[len(out)-MaxFailures/2:]...)
	}
	return out, omitted
}

// readReport reads one report by the first structure that applies. A
// record logged at an informational level is never a failure, whatever
// exception it names or prints: it is the application describing itself.
func readReport(lines []string) (failure, bool) {
	header := strings.TrimSpace(lines[0])
	if f, ok, structured := structuredFailure(header); structured {
		return f, ok
	}
	sev := reportSeverity(header)
	if sev == severityInformational {
		return failure{}, false
	}
	f, ok := textFailure(lines)
	if !ok {
		return failure{}, false
	}
	f.warning = sev == severityWarning
	return f, true
}

// recover marks a failure recovered when a later record, after its latest
// report, states success about something its messages name. A shutdown
// failure is not recovered: the application is stopping.
func (f *failure) recover(recoveries []recovery) {
	if f.disposition != investigation.DispositionNone || f.phase == investigation.PhaseShutdown {
		return
	}
	for _, r := range recoveries {
		if r.first < f.end {
			continue
		}
		for w := range r.words {
			if f.words[w] {
				f.disposition = investigation.DispositionRecovered
				return
			}
		}
	}
}

// textFailure reads a report that is not a structured record.
func textFailure(lines []string) (failure, bool) {
	header := strings.TrimSpace(lines[0])
	for _, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "Traceback (most recent call last):") {
			f, ok := pythonFailure(lines)
			f.uncaught = ok && strings.HasPrefix(header, "Traceback")
			return f, ok
		}
	}
	if f, ok := goFailure(lines); ok {
		return f, true
	}
	if f, ok := chainFailure(lines); ok {
		return f, true
	}
	return recordFailure(header, reportSeverity(header) == severityError)
}

var (
	// klogHeader is a klog record header; its first letter is the severity.
	klogHeader = regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}`)
	// slashDate is the date and time Go's standard logger prints.
	slashDate = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+`)
)

// reportSeverity is the severity a report's header declares, including the
// klog and Go standard logger headers the shared reader does not parse.
func reportSeverity(header string) severity {
	if m := klogHeader.FindStringSubmatch(header); m != nil {
		switch m[1] {
		case "E", "F":
			return severityError
		case "W":
			return severityWarning
		}
		return severityInformational
	}
	return structuredSeverity([]byte(strings.ToLower(slashDate.ReplaceAllString(header, ""))))
}

// chainFailure reads an exception chain. Its deepest explicitly linked
// cause is the selected exception; the operation is the nearest one stated
// at or above it.
func chainFailure(lines []string) (failure, bool) {
	c := parseChain(lines)
	links := c.main()
	if len(links) == 0 {
		return failure{}, false
	}
	header := strings.TrimSpace(lines[0])
	root := links[len(links)-1]
	f := failure{format: c.format, kind: investigation.KindException, exception: safeType(root.typ),
		chain: len(links), file: root.file, line: root.line, selected: root.msg, code: safeCode(root.code)}
	if f.exception == "" {
		return failure{}, false
	}
	if len(links) > 1 {
		f.outer = safeType(links[0].typ)
	}
	for i := len(links) - 1; i >= 0 && f.operation == ""; i-- {
		f.operation = operation(links[i].msg)
	}
	if f.operation == "" {
		f.operation = operation(header) // the log record the exception was printed under
	}
	for _, l := range links {
		f.context = append(f.context, l.msg)
	}
	if f.code == "" {
		f.code = safeCode(c.code)
	}
	if f.format == investigation.FormatUnknown && strings.HasPrefix(f.exception, "System.") && strings.Contains(f.exception, "Exception") {
		f.format = investigation.FormatDotNet
	}
	f.uncaught = runtimeStart(header) || crashLocation.MatchString(header) || strings.HasPrefix(header, "[Unhandled")
	// An exception printed alone, without a log record, a frame or a runtime
	// marker, counts only when it starts the line and is a qualified type
	// with a message, a linked chain, or states a failure in its message or
	// its type's name. A type named inside other text, or a bare type name,
	// is configuration or documentation.
	if c.frames == 0 && !f.uncaught && !appPrefix.MatchString(header) {
		typeCond, _ := typeCondition(root.typ)
		stated := operation(root.msg) != "" || messageCondition(root.msg) != investigation.ConditionNone ||
			typeCond != investigation.ConditionNone
		qualified := strings.ContainsAny(root.typ, ".+") && strings.TrimSpace(root.msg) != ""
		if !throwableHead.MatchString(header) || len(links) == 1 && !stated && !qualified {
			return failure{}, false
		}
	}
	return f, true
}

// recordFailure reads an error-severity record without an exception. The
// severity alone is not a failure: the message must state one.
func recordFailure(msg string, isError bool) (failure, bool) {
	if !isError {
		return failure{}, false
	}
	f := failure{kind: investigation.KindErrorRecord, operation: operation(msg), selected: msg, context: []string{msg}}
	if f.operation == "" && messageCondition(msg) == investigation.ConditionNone {
		return failure{}, false
	}
	return f, true
}

// key identifies the underlying failure, so its repeated reports merge.
// Location and wording are not part of it: one report may print frames
// that another omits.
func (f failure) key() string {
	cond, subject := f.condition()
	host, entity := reference(f.selected)
	k := []string{string(f.kind), f.exception, string(cond), subject, host, entity, f.code}
	if f.exception == "" {
		k = append(k, f.operation)
	}
	return strings.Join(k, "|")
}

func (f *failure) merge(g failure) {
	f.count++
	f.end = g.end
	f.uncaught = f.uncaught || g.uncaught
	if f.disposition != g.disposition {
		f.disposition = investigation.DispositionNone // reported both ways: not settled by the log
	}
	for w := range g.words {
		f.words[w] = true
	}
	f.warning = f.warning && g.warning
	f.partial = f.partial || g.partial
	if g.chain > f.chain {
		f.chain, f.outer = g.chain, g.outer
	}
	if f.file == "" {
		f.file, f.line = g.file, g.line
	}
	if f.operation == "" {
		f.operation = g.operation
	}
	if g.phase == investigation.PhaseStartup {
		f.phase = investigation.PhaseStartup
	}
	if f.format == investigation.FormatUnknown {
		f.format = g.format
	}
}

// condition is what the selected exception's type, else its message, else
// an explicit code reports, with the subject its type names.
func (f failure) condition() (investigation.Condition, string) {
	if c, subject := typeCondition(f.exception); c != investigation.ConditionNone {
		return c, subject
	}
	if c := messageCondition(f.selected); c != investigation.ConditionNone {
		return c, ""
	}
	return codeConditions[f.code], ""
}

// detail is the observation detail of a failure; only validated values.
func (f failure) detail() investigation.Detail {
	cond, subject := f.condition()
	host, entity := reference(f.selected)
	if f.outer == f.exception {
		f.outer = ""
	}
	return investigation.Detail{Exception: f.exception, File: f.file, Line: f.line, Operation: f.operation,
		Reason: f.code, Host: host, Count: f.count,
		Failure: investigation.FailureDetail{Format: f.format, Kind: f.kind, Outer: f.outer, Chain: f.chain,
			Phase: f.phase, Condition: cond, Subject: subject, Entity: entity, Uncaught: f.uncaught,
			Warning: f.warning, Partial: f.partial, Disposition: f.disposition}}
}

// failureObservation is the observation of one failure of read r.
func failureObservation(f failure, r Read, n int) investigation.Observation {
	o := investigation.Observation{ID: r.Evidence + ".failure" + strconv.Itoa(n), Code: investigation.CodeApplicationFailure,
		Source: investigation.SourceContainerLog, Strength: investigation.StrengthReported,
		Support: []string{r.Evidence}, Target: r.Target, CollectedAt: r.CollectedAt, Detail: f.detail()}
	if f.dated && (r.CollectedAt.IsZero() || !f.at.After(r.CollectedAt)) {
		o.EvidenceAt = f.at
	}
	return o
}
