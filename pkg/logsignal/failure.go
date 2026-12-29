package logsignal

import (
	"context"
	"regexp"
	"slices"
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
// familiar one. Message text is matched for generic features; the selected
// exception's own message is sanitized into the bounded reported reason
// (sanitize.go) and otherwise dropped.

// MaxFailures bounds the failures one read presents (failure_projection.go).
// Aggregation has its own bound, and the rest are counted as omitted.
const MaxFailures = 8

// failure is one report being read. selected is the message of the
// selected exception and context the messages of the whole report; both
// are discarded once its features and its reason are read.
type failure struct {
	format    investigation.FailureFormat
	kind      investigation.FailureKind
	exception string
	outer     string
	inner     string // raised before exception, without a message of its own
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
	stated    string // the message that explains the failure, when it is more than selected
	wrapper   string // the message of the exception or record that reported it
	vague     bool   // an error record that names no operation and no known condition
	// unlabelled: stated on the last plain output of a failed run (terminal_output.go)
	unlabelled bool
	// guarded: its message is released like plain output, not like the
	// message of a record every reader knows as an error.
	guarded bool
	// unqualified: the exception's package was not safe to show.
	unqualified bool
	// A failed operation no record marks as an error (failure_operation.go).
	unmarked  bool // its record has no level
	repeated  bool // it kept failing, and no later record says it works
	peer      string
	stands    investigation.Condition // what its wording says, when no condition word does
	continued bool                    // the application did ordinary work after its latest report
	// accompanied: it did ordinary work between the first and the latest
	accompanied bool

	// variable is the environment variable the report says is missing, and
	// lookup how it shows that (environment_key.go).
	variable string
	lookup   investigation.KeyLookup

	pattern   uint64 // of its group (failure_group.go), zero when read outside them
	terminal  bool   // its record says that it ended the application, or kept it from starting
	blocked   bool   // it shows work waiting for a resource it could not get (failure_blocked.go)
	contested bool   // a success concerns the same peer or instance
	recounted bool   // earlier reports of it were dropped, so count is a part
	judged    bool   // cond and subject hold its condition
	cond      investigation.Condition
	subject   string

	first, end  int // first line of its first report; line after its latest report
	at          time.Time
	last        time.Time // of its latest report; zero when unknown
	dated       bool
	count       int
	phase       investigation.FailurePhase
	disposition investigation.FailureDisposition

	// What became of it after its latest report (failure_recovery.go).
	recovery     investigation.RecoveryState
	open         bool // no later success read could concern it
	near         bool // one names what it concerns in part, and leaves the rest open
	contradicted bool
}

// extractFailures reads the failures in lines, in order of their first
// report.
//
// The phase needs positive evidence. It is startup when the report says the
// application failed to start and Kubernetes does not show this run started,
// or when the log shows the application starting, no work before the report,
// and Kubernetes says that this run had not completed startup. That no work
// was seen shows nothing by itself. It is running after completed startup or
// served work, and otherwise unknown.
//
// When the run ended in failure and no report explains it, its last output
// may (terminal_output.go); output is that text when nothing was read as
// the failure. Records of the probes' own requests are returned apart.
//
// ctx is checked before each report, which is the largest unit of work that
// is not interrupted. When it is done, what was read is incomplete and the
// caller discards it.
func extractFailures(ctx context.Context, lines []logLine, read Read) (x extraction) {
	starting, running, stopping := false, false, false
	x.groups = newFailureGroups(read.Identities, newSuccesses())
	x.run, x.cut = read.Identities.execution(read.Target), lastCut(lines)
	var works []workRecord // before the application stops
	probes := &x.probes
	for _, r := range segment(ctx, lines) {
		if ctx.Err() != nil {
			return x
		}
		f, ok := readReport(r.lines)
		if r.first == r.last && f.exception == "" && !f.uncaught && probes.take(read, strings.TrimSpace(plain(r.lines[0])), lines[r.first]) {
			lines[r.first].read = true
			continue
		}
		if code := detailedCode(r.details); ok && code != "" {
			f.code = code // stated under the exception as its code
		}
		if !ok {
			header, worked := strings.ToLower(strings.TrimSpace(r.lines[0])), false
			done := len(lifecycle([]byte(header))) > 0 && !gracefulShutdown.MatchString(header) || startupDone.MatchString(header)
			running = running || done
			starting = starting || !done && startingText.MatchString(header)
			stopping = stopping || shutdownMarker.MatchString(header) || gracefulShutdown.MatchString(header) || shutdownThread.MatchString(r.lines[0])
			if request, ok := readRequest(r.lines[0]); ok && request.status > 0 {
				if !stopping && read.served(request) {
					running = true
					works = append(works, workRecord{line: r.first, header: header, done: true})
				}
			} else if !stopping && (done || workText.MatchString(header)) {
				works = append(works, workRecord{line: r.first, header: header, done: done})
				worked = !done
				running = running || worked && productText.MatchString(header) && !statesClosing(header)
			}
			recovered := recoveryText.MatchString(header)
			if !stopping && statesSuccess(header, recovered, worked) {
				if id, ok := read.Identities.successIdentity(r.lines[0], recovered); ok {
					x.groups.succeeded(id, read.Identities.workerOf(r.lines[0]), r.first)
				} else if recovered {
					x.groups.successes.addUnnamed(id.operation, r.lines[0], r.first)
				}
			}
			continue
		}
		if f.code == "" {
			f.code = messageCode(f.message())
		}
		f.readVariable()
		text := strings.ToLower(strings.TrimSpace(r.lines[0]) + " " + strings.Join(f.context, " "))
		// Each phrase holds one of the words searched for first.
		switch {
		case stopping || containsAny(text, "destr", "shut", "while ", "closed") && shutdownText.MatchString(text):
			f.phase = investigation.PhaseShutdown
		case read.Startup != StartupComplete && (saysStartup(text) || slices.ContainsFunc(r.lines[1:min(len(r.lines), maxStatementLines)], func(l string) bool {
			return saysStartup(strings.ToLower(l))
		})):
			f.phase = investigation.PhaseStartup
		case running:
			f.phase = investigation.PhaseRunning
		case starting && read.Startup == StartupIncomplete:
			f.phase = investigation.PhaseStartup
		}
		switch {
		case containsAny(text, "simulat", "fault", "chaos", "drill") && simulatedRE.MatchString(text):
			f.disposition = investigation.DispositionSimulated
		case containsAny(text, "ignor", "expected", "handled", "without") && handledText.MatchString(text):
			f.disposition = investigation.DispositionHandled
		case goesOnAfter(lines, r.last), f.answered(read.Ending):
			f.disposition = investigation.DispositionHandled
		}
		for i := r.first; i <= r.last; i++ {
			lines[i].read = true
		}
		f.first, f.end, f.count, f.partial = r.first, r.last+1, 1, f.partial || r.partial
		f.at, f.dated = lines[r.first].at, lines[r.first].dated
		if f.dated {
			f.last = f.at
		}
		f.blocked = f.waits(text)
		f.terminal = f.uncaught || endsProgram(r.lines[0], text)
		x.spans = append(x.spans, reportSpan{r.first, r.last, x.groups.add(f, r.lines[0])})
	}
	x.kept = x.groups.failures()
	x.settle(nil, false)
	out, worked := x.kept, lastWork(works)
	x.worked = worked >= 0
	for i := range out {
		out[i].continued = worked >= out[i].end
	}
	closed := len(out)
	out, x.output = withClosing(ctx, lines, out, read.Ending)
	if closed < len(out) {
		x.outside = append(x.outside, out[closed:]...)
	}
	out, repeated := withOperations(ctx, lines, out, read.Ending)
	x.outside = append(x.outside, repeated.presented...)
	x.kept, x.withheld, x.unexamined = out, repeated.withheld, repeated.unexamined
	for _, list := range [][]failure{x.kept, x.withheld} {
		for i := range list {
			list[i].accompanied = workedBetween(works, list[i].first, list[i].end)
		}
	}
	x.settle(nil, false)
	if !unexplained(out) || slices.ContainsFunc(out, func(f failure) bool { return f.repeated && f.disposition == investigation.DispositionNone }) {
		x.output = nil
	}
	x.found = len(x.groups.seen) + len(x.outside)
	return x
}

// maxStatementLines is how far into a report a banner such as "APPLICATION
// FAILED TO START" is looked for.
const maxStatementLines = 8

func saysStartup(text string) bool {
	return containsAny(text, "start", "boot", "launch", "initializ", "run failed") && startupStatement.MatchString(text)
}

// lastCut is the last line that could not be read, -1 without one.
func lastCut(lines []logLine) int {
	for i, l := range slices.Backward(lines) {
		if l.cut {
			return i
		}
	}
	return -1
}

// productText is a record of work the application exists to do, unlike one
// that says it loaded, initialized or completed something while starting.
var productText = withWords(`\b(?:served|processed|handled|committed|published|accepted|delivered)\b`, "served", "processed", "handled", "committed", "published", "accepted", "delivered")

// extraction is what one read reports about failures: found counts the
// distinct ones. All of it stays in memory; what is presented is chosen from
// it afterwards (Examination).
type extraction struct {
	run        uint64    // the execution, as Identities hashes it
	cut        int       // last line that could not be read, -1 without one
	kept       []failure // every one that could be presented
	found      int
	spans      []reportSpan // of every report in kept's groups, also dropped ones
	probes     probeRecords
	output     []closingLine
	groups     *failureGroups
	outside    []failure // presentable failures read outside the groups
	withheld   []failure // repeated operations that an error takes precedence over
	unexamined int       // records in which a repeated operation was not looked for
	worked     bool      // the read holds a record of ordinary work
	outlived   bool      // the run went on after it: it worked, or ended much later (Relate)
}

// endsProgram reports a record that says it ended the application or kept
// it from starting. text is the report in lower case.
func endsProgram(header, text string) bool {
	return containsAny(text, "fatal", "panic", "emerg", "abort") && fatalRecord.MatchString(strings.TrimSpace(header)) ||
		containsAny(text, "start", "boot", "launch", "initializ", "run failed") && applicationStart.MatchString(text)
}

// readReport reads one report by the first structure that applies. A
// record logged at an informational level is never a failure, whatever
// exception it names or prints: it is the application describing itself.
func readReport(lines []string) (failure, bool) {
	header := strings.TrimSpace(lines[0])
	if f, ok, structured := structuredFailure(header); structured {
		return f, ok
	}
	lines, own := plainReport(lines)
	if own {
		header = lines[0]
	}
	sev := reportSeverity(header)
	if sev == severityInformational {
		return raisedFailure(maskReport(lines)) // an exit report names its exception whatever its level
	}
	lines = maskReport(lines)
	f, ok := textFailure(inlineCauses(lines))
	if !ok && own {
		f, ok = rejectedValue(strings.TrimSpace(lines[0]))
	}
	if !ok {
		return failure{}, false
	}
	f.guarded = own && f.exception == ""
	f.warning = sev == severityWarning
	return f, true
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
	if f, ok := rustFailure(lines); ok {
		return f, true
	}
	if f, ok := raisedFailure(lines); ok {
		return f, true
	}
	if m := shellError.FindStringSubmatch(header); m != nil {
		return recordFailure(m[1], true)
	}
	if reportSeverity(header) != severityError {
		return failure{}, false
	}
	body := recordBody(header)
	if body == "" || netConsole.MatchString(header) {
		body = bannerText(lines[1:])
	}
	if strings.HasSuffix(body, ":") && len(lines) > 1 {
		body += " " + bannerText(lines[1:min(len(lines), 4)]) // it announces what follows
	}
	if i := strings.Index(body, "{\""); i > 0 && strings.HasSuffix(body, "}") {
		// A console logger's fields follow the message as one JSON object.
		if fields, ok := flatJSON(body[i:]); ok {
			if stated := firstField(fields, append(errorKeys, reasonKeys...)); stated != "" {
				f, ok := recordFailure(stated, true)
				f.wrapper = strings.TrimSpace(body[:i])
				f.context = append(f.context, f.wrapper)
				if f.operation == "" {
					f.operation = operation(f.wrapper)
				}
				return f, ok
			}
			body = strings.TrimSpace(body[:i])
		}
	}
	f, ok := recordFailure(body, true)
	return f, ok || fatalRecord.MatchString(header) && explains(body, "")
}

var (
	// netConsole is the header line of .NET's console logger; its message
	// follows on indented lines.
	netConsole = regexp.MustCompile(`^(fail|crit|warn|info|dbug|trce): [\w.\x60+]+\[\d+\]$`)
	// alarm is a syslog-style severity in brackets or a leading abort word.
	alarm = regexp.MustCompile(`^(?:\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\s+)?(?:\[(?:emerg|alert|crit|error|fatal)\]|(?i:abort(?:ed)?|fatal|panic):)\s`)
	// fatalRecord is a record of the severity that ends a program: whatever
	// it says is why.
	fatalRecord = regexp.MustCompile(`^(?:\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\s+)?\[?(?i:fatal|panic|emerg|abort(?:ed)?)\b`)
	// shellError is a shell's report about one line of a script.
	shellError = regexp.MustCompile(`^(?:\S+\.sh|(?:/\S+/)?(?:ba|da|a|z)?sh): (?:line )?\d+: (.+)$`)
	// klogHeader is a klog record header; its first letter is the severity.
	klogHeader = regexp.MustCompile(`^([IWEF])\d{4} \d{2}:\d{2}:\d{2}`)
	// slashDate is the date and time Go's standard logger prints.
	slashDate = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+`)
)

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
		chain: len(links), file: root.file, line: root.line, selected: root.msg, code: errorLabel(root.code)}
	if f.exception == "" {
		// A package name that cannot be told from a generated value is
		// dropped; the type's own name still says what was raised.
		f.exception, f.unqualified = safeType(simpleName(root.typ)), true
	}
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
	for i := len(links) - 2; i >= 0 && f.wrapper == ""; i-- {
		if adds(links[i].msg, root.msg) {
			f.wrapper = links[i].msg
		}
	}
	if appPrefix.MatchString(header) {
		if c.stray && len(links) == 1 {
			f.file, f.line = "", 0 // another writer's frames surround it: none is known to be its own
		}
		body := recordBody(header)
		if start, ok := inlineThrowable(body); ok {
			body = strings.TrimRight(body[:start], " :;[(-")
		}
		if netConsole.MatchString(header) && len(lines) > 1 && !throwableHead.MatchString(strings.TrimSpace(lines[1])) {
			body = strings.TrimSpace(lines[1])
		}
		f.context = append(f.context, body)
		if f.wrapper == "" {
			f.wrapper = body
		}
	}
	if f.code == "" {
		f.code = errorLabel(c.code)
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
// severity alone is not a failure: the message must state one, by an
// operation that failed, a known condition or a stated problem.
func recordFailure(msg string, isError bool) (failure, bool) {
	if !isError {
		return failure{}, false
	}
	f := failure{kind: investigation.KindErrorRecord, operation: operation(msg), selected: msg, context: []string{msg}}
	if f.operation == "" && messageCondition(msg) == investigation.ConditionNone {
		f.vague = !attempt.MatchString(msg)
		return f, statesProblem(msg)
	}
	return f, true
}

// condition is what the selected exception's type, else its message, else
// an explicit code reports, with the subject its type names.
func (f failure) condition() (investigation.Condition, string) {
	if f.judged {
		return f.cond, f.subject
	}
	if c, subject := typeCondition(f.exception); c != investigation.ConditionNone {
		return c, subject
	}
	if c := messageCondition(f.selected); c != investigation.ConditionNone {
		if c == investigation.ConditionExpired {
			return c, expiredSubject(f.selected)
		}
		return c, ""
	}
	if c := codeConditions[f.code]; c != investigation.ConditionNone {
		return c, ""
	}
	return f.stands, ""
}

// judge keeps the condition, which no later report of f changes.
func (f *failure) judge() {
	f.cond, f.subject = f.condition()
	f.judged = true
}

// message is the text that explains the failure.
func (f failure) message() string {
	if f.stated != "" {
		return f.stated
	}
	return f.selected
}

// standing is what kind of report the messages of f come from.
func (f failure) standing() standing {
	switch {
	case f.unlabelled, f.guarded:
		return printed
	case f.exception != "":
		return thrown
	}
	return reported
}

// detail is the observation detail of a failure: validated values, and its
// reason as s sanitizes it.
func (f failure) detail(s *Sanitizer) investigation.Detail {
	cond, subject := f.condition()
	host, entity := failingHost(f.selected)
	for i := 0; i < len(f.context) && host == ""; i++ {
		host, entity = failingHost(f.context[i]) // the report names the peer elsewhere
	}
	if f.peer != "" {
		host, entity = f.peer, ""
	}
	if f.blocked && subject == "" && (cond == investigation.ConditionUnavailable || cond == investigation.ConditionExhausted) {
		subject = f.awaited()
	}
	reason := s.reportedReason(f.message(), f.wrapper, f.exception, f.standing())
	f.releaseFields(s, &host, &entity)
	named := namedResource(reason.Text)
	if lib := sharedFile.FindString(reason.Text); lib != "" && cond == investigation.ConditionNotFound {
		named = lib
	}
	if named == host {
		named = ""
	}
	if f.outer == f.exception {
		f.outer = ""
	}
	stated := statement(reason.Text)
	for _, text := range []string{reason.Text, reason.Context} {
		if stated.Asserts == investigation.AssertNone && text != "" {
			stated = reasonSubject(text)
		}
	}
	if stated.Asserts == investigation.AssertFact && 2*len(stated.State) > len(reason.Text) && reason.Context == "" {
		stated.State = "" // the reason itself, which is shown beside the check
	}
	if f.code != "" && (f.code == named || f.code == stated.Subject) {
		f.code = "" // a setting's name read as an error code
	}
	return investigation.Detail{Exception: f.exception, File: f.file, Line: f.line, Key: f.variable, Operation: f.operation,
		Reason: f.code, Host: host, Count: f.count,
		Failure: investigation.FailureDetail{Format: f.format, Kind: f.kind, Outer: f.outer, Chain: f.chain,
			Phase: f.phase, Condition: cond, Subject: subject, Entity: entity, Uncaught: f.uncaught,
			Warning: f.warning, Partial: f.partial, Disposition: f.disposition, Vague: f.vague,
			Unlabelled: f.unlabelled, Continued: f.continued, Inner: f.inner,
			Unmarked: f.unmarked, Repeated: f.repeated && f.open, LastAt: f.last,
			Terminal: f.terminal, Blocked: f.blocked, Contradicted: f.contradicted, Recovery: f.recovery, Open: f.open,
			Named: named, Lookup: f.lookup, FailureText: investigation.FailureText{Reported: reason, Statement: stated}}}
}

// releaseFields drops from the values derived from the report's messages
// whatever release does not keep in those messages, so that no field shows
// what the reason withholds.
func (f *failure) releaseFields(s *Sanitizer, host, entity *string) {
	var kept strings.Builder
	for _, text := range append([]string{f.selected, f.stated, f.wrapper}, f.context...) {
		kept.WriteString(s.release(oneLine(text), f.standing()) + "\n")
	}
	said := kept.String()
	if !vouched(*host, said) {
		*host, *entity = "", ""
	} else if !vouched(*entity, said) {
		*entity = ""
	}
	if verb, object, named := strings.Cut(f.operation, "_"); named && !vouched(object, said) {
		f.operation = verb
	}
	if !vouched(f.variable, said) {
		f.variable, f.lookup = "", ""
	}
	if f.code != "" && !errorForm.MatchString(f.code) && generated(f.code) {
		f.code = ""
	}
}

// failureObservation is the observation of one failure of read r.
func failureObservation(f failure, r Read, n int, s *Sanitizer) investigation.Observation {
	o := investigation.Observation{ID: r.Evidence + ".failure" + strconv.Itoa(n), Code: investigation.CodeApplicationFailure,
		Source: investigation.SourceContainerLog, Strength: investigation.StrengthReported,
		Support: []string{r.Evidence}, Target: r.Target, CollectedAt: r.CollectedAt, Detail: f.detail(s)}
	if f.dated && (r.CollectedAt.IsZero() || !f.at.After(r.CollectedAt)) {
		o.EvidenceAt = f.at
	}
	return o
}
