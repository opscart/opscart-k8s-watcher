package logsignal

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/opscart/opscart-k8s-watcher/pkg/investigation"
)

// The last output of a run. Many programs say why they stop on a plain line,
// without a severity, an exception or a stack trace. Position is then the
// evidence: what a run printed last before it ended, once shutdown messages,
// progress, repeated background records, stack frames and instructions are
// set aside. When the run failed and those lines state a problem, they are
// the failure the application reported. Otherwise they are kept only as an
// uninterpreted excerpt, which is never a finding.

// Ending is what Kubernetes reports about the run a read covers. It decides
// whether the run's last output can say why it ended.
type Ending string

const (
	EndingUnknown Ending = ""
	EndingFailed  Ending = "failed"  // exited non-zero on its own
	EndingStopped Ending = "stopped" // ended on a signal, by the kubelet or for memory
	EndingClean   Ending = "clean"   // exited 0
	EndingUnready Ending = "unready" // running and not ready
	EndingHealthy Ending = "healthy" // running and ready
)

const (
	maxClosingLines = 3   // lines of one excerpt
	maxClosingLine  = 400 // bytes of one line that are matched and shown
	repeatedShape   = 3   // records of one shape that make it background
)

var (
	// programPrefix is a program's name before its own message.
	programPrefix = regexp.MustCompile(`^(?:[a-z][\w.-]{0,40}(?:\[\d+\])?[:>]|[|*•>→-])\s+`)
	// closingText is a line that only says the program stops or how.
	closingText = regexp.MustCompile(`(?i)^(?:good)?bye\b.{0,12}$|^(?:(?:now |the )?[\w.-]+ ){0,3}(?:quit(?:ting)?|halt(?:ed|ing)?|exit(?:ed|ing)?|stop(?:ped|ping)|clos(?:ed|ing)|terminat(?:ed|ing)|abort(?:ed|ing)?|shut(?:ting)? ?down|shutdown|finished|done|end|ended)(?: (?:now|early|here|gracefully|cleanly|complete[d]?))?(?:,? (?:with )?(?:exit )?(?:code|status) \d+)?(?: \(pid:? ?\d+\))?$|^(?:[\w-]+\.)+(?:stopped|stopping|exit(?:ed)?|shutdown|closed|end)$`)
	// leavingText ends a line that announces the program is stopping.
	leavingText = regexp.MustCompile(`(?i)\b(?:exiting|quitting|shutting down)\W*$|\bshutting down with (?:code|status) \d+$|\b(?:received|caught|got) (?:signal|sig[a-z]+|terminated)\b`)
	// progressText is ordinary work, which says nothing about a failure.
	progressText = regexp.MustCompile(`(?i)\b(?:open(?:ed|ing)|load(?:ed|ing)|read(?:ing)?|queued|start(?:ed|ing|up)|boot(?:ed|ing)?|connect(?:ed|ing)|request(?:ed|ing)|check(?:ed|ing)|ready|receiv(?:ed|ing)|process(?:ed|ing)|listening|serving|served|register(?:ed|ing)|initiali[sz]\w+|posted|declaring|importing|imported|warming|accepted|version|welcome|using|fetch(?:ed|ing)|scann(?:ed|ing)|complete[d]?|succe\w+|render(?:ed|ing)|sync(?:ed|ing)|v?\d+\.\d+(?:\.\d+)? ready|answer from)\b|\bok(?:=true)?$`)
	// carriesOn is an application's statement that it goes on after a failure.
	carriesOn = withWords(`(?i)\b(?:carrying|going|moving|press\w*) on\b|\b(?:continuing|proceeding|starting|running) (?:without|anyway|with (?:the )?(?:default|cached|previous|last|stale|reduced|limited))\b|\b(?:is|are|was) (?:optional|not required|non-?(?:fatal|critical|essential))\b|\bnon-?fatal\b|\bfalling back\b|\busing (?:the )?(?:defaults?|cached|fallback|last known|previous)\b|\bdegraded mode\b|\bskipping (?:it|this|that)\b`, "ing on", "press", "continuing", "proceeding", "starting", "running", "optional", "not required", "non", "falling back", "using ", "degraded mode", "skipping ")
	// boilerplate are lines about help, licences and runtimes.
	boilerplate = regexp.MustCompile(`(?i)^(?:usage|note|hint|tip)\b\s*:|\bfor more (?:information|details)\b|--help\b|^node\.js v\d|\bcopyright\b|\(c\) |\bwarranty\b|\bstack ?trace\b|^full (?:log|report)\b`)
	// closingProblem widens problem with the plain words by which a program
	// says why it does not go on. It is read only of a failed run's last
	// output, where such a line has little else to mean.
	closingProblem = regexp.MustCompile(`(?i)\b(?:nothing|nobody|none|neither|without|but|instead|incomplete|empty|negative|too|must|expected|expects|insists?|unless|stale|gap|taken|withheld|withdrawn|declined|error|errors|unbound|wrong|bad|gave up|giving up|unapproved|unrecorded|unsigned|already|both|disagrees?|differs?|short of|needs?|ran out|used up|over the|above the|below the|beyond|ends|undone|unusable|unrecogni[sz]ed|dead|illegal|malformed|unresolved|in doubt|refers back|circular|cycle|will not|do not|did not|does not|[45]\d\d)\b`)
	// allWell says that the thing named is as it should be.
	allWell = regexp.MustCompile(`(?i)\b(?:is|are|was|were|looks?) (?:fine|ok|okay|healthy|good|normal|within (?:limits?|budget|range))\b`)
	// noProblem denies a problem, or counts none.
	noProblem = regexp.MustCompile(`(?i)\b(?:0|no|zero|without(?: any)?) (?:[\w-]+ ){0,2}?(?:errors?|failures?|problems?|issues?|warnings?|fatal|failed(?: \w+)?|conflicts?|rejected|missing|changes)\b|\b(?:errors?|failures?|failed|warnings?|rejected|missing)\s*[=:]\s*(?:0|none|false)\b|\bok=true\b`)
)

// closingLine is one line of a run's last output.
type closingLine struct {
	at    int // line index
	text  string
	level severity
}

// closingOutput is the run's last output after line from: at most
// maxClosingLines lines, in order, without noise and without the progress
// that precedes what they say.
func closingOutput(ctx context.Context, lines []logLine, from int) []closingLine {
	var kept []closingLine
	shapes := map[string]int{}
	for i := from; i < len(lines); i++ {
		if ctx.Err() != nil {
			return nil
		}
		l := lines[i]
		if l.cut || l.claimed || l.read {
			continue
		}
		text, level := outputText(l.text)
		if !tells(text) {
			continue
		}
		shapes[shapeOf(text)]++
		kept = append(kept, closingLine{i, text, level})
	}
	var out []closingLine
	for i := len(kept) - 1; i >= 0 && len(out) < maxClosingLines; i-- {
		if shapes[shapeOf(kept[i].text)] < repeatedShape {
			out = append([]closingLine{kept[i]}, out...)
		}
	}
	// Progress before, or beside, a line that says more is not part of it.
	progress := func(l closingLine) bool { return progressText.MatchString(l.text) && !statesClosing(l.text) }
	telling := slices.ContainsFunc(out, func(l closingLine) bool { return !progress(l) })
	trimmed := out[:0]
	for _, l := range out {
		if telling && progress(l) {
			continue
		}
		trimmed = append(trimmed, l)
	}
	return trimmed
}

// outputText is the message of any record, in its own words, and the level
// it declares. It is masked as a whole first: what is taken off as a prefix
// may be the label that marks the rest as a credential.
func outputText(raw string) (string, severity) {
	t := strings.TrimSpace(maskMessage(plain(raw)))
	if t == "" || frameStart.MatchString(t) || pythonFrame.MatchString(t) || goFile.MatchString(t) || goroutine.MatchString(t) {
		return "", severityUnknown
	}
	level := reportSeverity(t)
	if fields, ok := localFields(t); ok {
		message, reason := recordWords(fields)
		if level == severityUnknown {
			level = shapeLevel(fields)
		}
		if reason != "" && message != "" {
			message += ": "
		}
		return clip(message + reason), level
	}
	if t[0] == '{' || t[0] == '[' && strings.HasSuffix(t, "]") {
		return "", level // an object that cannot be read
	}
	return clip(strings.Trim(recordBody(t), "=~*#-_ ")), level
}

func clip(s string) string {
	if len(s) <= maxClosingLine {
		return s
	}
	return strings.ToValidUTF8(s[:strings.LastIndexByte(s[:maxClosingLine], ' ')+1], "") + "…"
}

// tells reports whether a line says something about the program's work.
func tells(text string) bool {
	body := programPrefix.ReplaceAllString(text, "")
	letters, broken := 0, strings.Count(text, "\uFFFD")
	for _, r := range body {
		if unicode.IsLetter(r) {
			letters++
		}
	}
	trimmed := strings.TrimRight(body, ".! ")
	switch {
	case letters < 3 || broken > 1,
		closingText.MatchString(trimmed), boilerplate.MatchString(body), carriesOn.MatchString(body),
		guidance.MatchString(body), chainMarker.MatchString(body):
		return false
	case leavingText.MatchString(trimmed):
		return problem.MatchString(noProblem.ReplaceAllString(leavingText.ReplaceAllString(trimmed, ""), " "))
	}
	return true
}

// shapeOf is a record without its values, by which repeated records are
// recognized.
func shapeOf(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsDigit(r) {
			return -1
		}
		return r
	}, text)
}

func statesClosing(text string) bool {
	text = noProblem.ReplaceAllString(text, " ")
	if allWell.MatchString(text) {
		return false
	}
	if _, thrown := inlineThrowable(text); thrown {
		return true
	}
	return problem.MatchString(text) || closingProblem.MatchString(text) || messageCondition(text) != investigation.ConditionNone
}

// closingFailure reads a failed run's last output as the failure the
// application reported, when it states a problem.
func closingFailure(output []closingLine) (failure, bool) {
	var parts []string
	lead := -1
	for i, l := range output {
		parts = append(parts, contextGroup.ReplaceAllString(l.text, "")) // client settings are not what failed
		if lead < 0 && statesClosing(l.text) {
			lead = i
		}
	}
	text := strings.Join(parts, " / ")
	if lead < 0 || !explains(text, "") {
		return failure{}, false
	}
	masked := maskMessage(text)
	f, _ := recordFailure(masked, true)
	f.connecting(masked)
	if start, ok := inlineThrowable(output[lead].text); ok {
		if c, ok := chainFailure([]string{maskMessage(output[lead].text[start:])}); ok {
			f.exception, f.kind, f.code, f.vague = c.exception, c.kind, c.code, false
		}
	}
	f.unlabelled, f.count = true, 1
	f.first, f.end = output[lead].at, output[len(output)-1].at+1
	return f, true
}

// excerpt is a run's last output as an uninterpreted excerpt. No record marks
// these lines as an error, so release keeps little more than their plain words.
func (s *Sanitizer) excerpt(output []closingLine) investigation.ReportedReason {
	var parts []string
	for _, l := range output {
		parts = append(parts, l.text)
	}
	if len(parts) == 0 {
		return investigation.ReportedReason{}
	}
	joined := strings.Join(parts, " / ")
	text, truncated, changed, ok := s.logged(joined, printed, investigation.MaxReason)
	if !ok {
		return investigation.ReportedReason{State: investigation.ReasonWithheld}
	}
	return investigation.ReportedReason{State: investigation.ReasonStated, Text: text, Truncated: truncated,
		Redacted: changed || strings.Contains(text, redacted)}
}

// workText is a record of ordinary work done.
var workText = withWords(`\b(?:serving|served|processed|handled|completed|committed|published|accepted|listening|ready|started|loaded|loading)\b`, "serving", "served", "processed", "handled", "completed", "committed", "published", "accepted", "listening", "ready", "started", "loaded", "loading")

// workRecord is a record that says it did ordinary work. done marks the ones
// that report the application started; any other may still state a problem.
type workRecord struct {
	line   int
	header string
	done   bool
}

// lastWork is the line of the last record of ordinary work, -1 without one.
// It reads from the end, since only the last one is asked for.
func lastWork(works []workRecord) int {
	for _, w := range slices.Backward(works) {
		if w.done || !statesClosing(w.header) {
			return w.line
		}
	}
	return -1
}

// workedBetween reports ordinary work between the lines first and end.
func workedBetween(works []workRecord, first, end int) bool {
	at, _ := slices.BinarySearchFunc(works, first, func(w workRecord, line int) int { return w.line - line })
	for ; at < len(works) && works[at].line < end; at++ {
		if works[at].done || !statesClosing(works[at].header) {
			return true
		}
	}
	return false
}

// goesOnAfter reports a statement right after a report that the application
// carries on without what failed.
func goesOnAfter(lines []logLine, last int) bool {
	for i := last + 1; i < min(len(lines), last+3); i++ {
		if t := strings.TrimSpace(lines[i].text); t != "" && !lines[i].cut {
			return carriesOn.MatchString(t[:min(len(t), maxClosingLine)])
		}
	}
	return false
}

// withClosing adds the failure a failed run's last output states, when no
// report before it can be why the run ended: there is none, the log says it
// did not stay a failure, or the application worked on after it. output is
// the run's last output when nothing explains the ending.
func withClosing(ctx context.Context, lines []logLine, out []failure, ending Ending) ([]failure, []closingLine) {
	if ending == EndingUnknown || ending == EndingHealthy {
		return out, nil
	}
	from, unexplained := 0, true
	for _, f := range out {
		if f.disposition == investigation.DispositionNone || f.disposition == investigation.DispositionSimulated {
			if !f.warning && f.phase != investigation.PhaseShutdown {
				// A success that may concern it leaves open whether it stood.
				unexplained = unexplained && (f.continued || !f.open) && !f.uncaught
				from = max(from, f.end)
			}
		}
	}
	if !unexplained {
		return out, nil
	}
	output := closingOutput(ctx, lines, from)
	if ending != EndingFailed {
		if from > 0 {
			return out, nil
		}
		return out, output
	}
	f, ok := closingFailure(output)
	if !ok {
		if from > 0 {
			return out, nil
		}
		return out, output
	}
	f.at, f.dated = lines[f.first].at, lines[f.first].dated
	if f.code == "" {
		f.code = messageCode(f.message())
	}
	f.readVariable()
	return append(out, f), nil
}
