package main

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// selectFailureBlocks reads the same bounded log bytes the first investigation
// request already reads and groups them into short failure blocks. It is the
// only block selector: failureContextExcerpt (failure_context.go) sanitizes its
// selection into the provider excerpt. The selected raw text is not sanitized,
// so it must stay in memory and never be logged, persisted or sent as is.
//
// Grouping uses generic structure: record starts (a declared error severity,
// termination markers, exception-form lines and the failures the local engine
// located), continuation lines (indentation, cause chains, frames, runtime stack
// headers) and what a line adds beyond the block header. It does not look for
// particular products, classes, status codes or remedies; npm's prefixed output
// is the one exception (investigation_npm_block.go). Which blocks are kept is
// decided in investigation_failure_choice.go.

const (
	maxFailureBlocks    = 3
	maxBlockLines       = 4 // header plus at most three causes
	maxBlockLineBytes   = 400
	failureBlockTailEnd = "\u2026"
)

type failureBlock struct {
	Lines     []string // selected raw lines in log order
	Positions []int    // source line index (0-based) of each selected line
	After     []string // text that belongs directly after each selected line: its top stack frame, or a Python traceback's failing frame
	Start     int      // first and last source line of the block, inclusive; a
	End       int      // native status that follows a native header is included
	Omitted   int      // continuation lines of the block that were not selected
	Truncated bool
	Lead      bool // the local engine cites this failure
	Outcome   bool // it says only how a process ended
	Primary   bool // the local engine selects this failure
	Moved     bool // it precedes the selected failure in the log and is shown after it
}

type failureSelection struct {
	Blocks        []failureBlock
	OmittedBlocks int
	// PrivateKeyWithheld is set when a PEM-delimited region was excluded from the read.
	PrivateKeyWithheld bool
	// Ambiguous is set when several independent failures were found. The log
	// alone does not say which one initiated the others, so none is preferred.
	Ambiguous bool
	// Settled counts failures left out because the log shows that they
	// recovered or were handled, Isolated those of a container that is well.
	Settled, Isolated int
}

type stackState int

const (
	stackNone stackState = iota
	stackPython
	stackPythonChain
	stackGo
)

var (
	severityStart = regexp.MustCompile(`^\[?(?:ERROR|FATAL|SEVERE|CRITICAL|PANIC)\]?\b|(?i:\blevel=(?:error|fatal|critical|panic)\b)|(?i:"level"\s*:\s*"(?:error|fatal|critical|panic)")`)
	runtimeStart  = regexp.MustCompile(`^(?:panic: |fatal error: |Exception in thread "|Traceback \(most recent call last\):$)`)
	// goFlagError is what Go's flag package prints before a program's usage.
	goFlagError = regexp.MustCompile(`^(?:flag provided but not defined: -|flag needs an argument: -|bad flag syntax: -|invalid value ".*" for flag -|invalid boolean (?:value ".*" for|flag) -?\S)`)
	// rubyAborted heads the report of a Rake application, by its name; the
	// message is on the next line.
	rubyAborted    = regexp.MustCompile(`^[\w-]+ aborted!$`)
	exceptionForm  = regexp.MustCompile(`^(?:[A-Za-z_$][\w$]*\.)*(?:[A-Z][\w$]*)?(?:Exception|Error|Failure|Fault):(?:\s|$)`)
	causeLine      = regexp.MustCompile(`^(?:Caused by|Suppressed): `)
	frameLine      = regexp.MustCompile(`^(?:at \S|\.\.\. \d+ (?:more|common frames omitted)$|created by )`)
	pythonChain    = regexp.MustCompile(`^(?:During handling of the above exception|The above exception was the direct cause)`)
	pythonTerminal = regexp.MustCompile(`^[A-Za-z_][\w.]*(?::\s|$)`)
	goStackHeader  = regexp.MustCompile(`^goroutine \d+ \[`)
	goCallLine     = regexp.MustCompile(`^[\w./*()\[\]-]+\(.*\)$`)
	terminationEnd = regexp.MustCompile(`^(?:exit status \d+|exited with code [1-9]\d*|Killed|signal: \w+|(?i:.*\bworker\b.*\b(?:exited|terminated|killed|failed to boot)\b.*)|(?i:.*\bcontainer\b.*\bexited with (?:code|status) [1-9]\d*.*))$`)
	pythonFrame    = regexp.MustCompile(`^File "[^"]*", line \d+`)
	wordToken      = regexp.MustCompile(`[A-Za-z0-9_.$]+`)
)

type openBlock struct {
	header    string
	start     int
	end       int
	causePos  []int
	severity  bool // header is a bare severity record whose throwable may follow
	outcome   bool // it says only how a process ended
	npm       *npmLines
	causes    []string
	omitted   int
	truncated bool
	// topFrame[0] is the first stack frame under the header, topFrame[i+1] the one
	// under cause i; pyFrame is a Python traceback's last frame, never its code lines.
	topFrame   []string
	awaitFrame int // index in topFrame still waiting for its frame, -1 when none
	pyFrame    string
	source     bool // the previous line was an unindented Python frame, whose code line follows
}

func selectFailureBlocks(data []byte, known logFailures) failureSelection {
	var blocks []*openBlock
	var cur *openBlock
	var selection failureSelection
	state := stackNone
	inPEM := false
	for lineNo := 0; len(data) > 0; lineNo++ {
		var raw []byte
		if slices.Contains(known.segments, lineNo) {
			cur, state = nil, stackNone // nothing continues across records that were not read
		}
		raw, data, _ = bytes.Cut(data, []byte("\n"))
		// A PEM-delimited region is excluded from the whole read, exactly as the
		// excerpt sanitizer excludes it; block spans and later slices of the read
		// must never reach into it, so the boundary is enforced here, once, over
		// the full input. Text before the key on the same line is the diagnostic
		// sentence and is kept.
		if idx := bytes.Index(raw, []byte("-----BEGIN ")); idx >= 0 && !inPEM {
			inPEM = !bytes.Contains(raw[idx:], []byte("-----END "))
			selection.PrivateKeyWithheld = true
			raw = raw[:idx]
			if prefix, _ := recordText(string(raw)); prefix == "" {
				cur, state = nil, stackNone
				continue
			}
			trimmed := bytes.TrimRight(raw, " \t")
			raw = append(trimmed[:len(trimmed):len(trimmed)], " [private key withheld]"...)
		} else if inPEM {
			inPEM = !bytes.Contains(raw, []byte("-----END "))
			cur, state = nil, stackNone
			continue
		}
		text, indented := recordText(string(raw))
		if text == "" {
			continue
		}
		if len(raw) > 8192 {
			cur, state = nil, stackNone
			continue
		}
		if npmLine.MatchString(text) {
			if cur == nil || cur.npm == nil {
				cur, state = &openBlock{start: lineNo, topFrame: []string{""}, awaitFrame: -1, npm: &npmLines{}}, stackNone
				blocks = append(blocks, cur)
			}
			cur.end = lineNo
			cur.npm.add(text, lineNo)
			continue
		}
		if cur != nil && cur.npm != nil {
			cur = nil
		}
		if cur != nil {
			if _, isStatus := parseNativeDiagnostic(text); isStatus {
				cur.end = lineNo // a native status line continues the block; the extractor decides whom it describes
				continue
			}
			role, next, ok := continuation(text, indented, state, cur)
			if !ok && known.within(cur.start, lineNo) {
				role, next, ok = "detail", state, true
			}
			if ok && known.states(lineNo) {
				role = "cause" // the engine read the failure's message here
			}
			if ok && !(role == "detail" && known.leads(lineNo)) {
				state = next
				cur.end = lineNo
				cur.source = !indented && pythonFrame.MatchString(text)
				switch {
				case role == "cause":
					if terminationEnd.MatchString(text) && len(cur.causes) >= maxBlockLines-1 {
						// An outcome takes no cause's place.
						cur, state = &openBlock{start: lineNo, end: lineNo, topFrame: []string{""}, header: text, outcome: true}, stackNone
						blocks = append(blocks, cur)
						continue
					}
					cur.addCause(text, lineNo)
				default:
					cur.omitted++
					cur.noteDetail(text)
				}
				continue
			}
		}
		cur, state = nil, stackNone
		// A line the logger marks as an error, in whatever layout.
		severe := severityStart.MatchString(text) || logsignal.ErrorRecord(text)
		if severe || known.begins(lineNo) || runtimeStart.MatchString(text) || exceptionForm.MatchString(text) ||
			causeLine.MatchString(text) || terminationEnd.MatchString(text) || goFlagError.MatchString(text) || rubyAborted.MatchString(text) {
			cur = &openBlock{start: lineNo, end: lineNo, topFrame: []string{""}, header: text, severity: severe && !exceptionForm.MatchString(text), outcome: terminationEnd.MatchString(text)}
			blocks = append(blocks, cur)
			switch {
			case strings.HasPrefix(text, "Traceback ("):
				state = stackPython
			case goStackHeader.MatchString(text):
				state = stackGo
			}
		}
	}
	for _, b := range blocks {
		if b.npm != nil {
			b.outcome = !b.npm.settle(b)
		}
	}
	compacted := chooseFailureBlocks(blocks, known)
	compacted.PrivateKeyWithheld = selection.PrivateKeyWithheld
	return compacted
}

func (b *openBlock) addCause(text string, line int) {
	b.causes = append(b.causes, text)
	b.causePos = append(b.causePos, line)
	b.topFrame = append(b.topFrame, "")
	b.awaitFrame = len(b.causes)
}

// noteDetail records the first stack frame under the current header or cause, and a
// Python traceback's most recent frame. Code and caret lines are not kept.
func (b *openBlock) noteDetail(text string) {
	switch {
	case strings.HasPrefix(text, "at ") && b.awaitFrame >= 0 && b.awaitFrame < len(b.topFrame) && b.topFrame[b.awaitFrame] == "":
		b.topFrame[b.awaitFrame] = text
	case pythonFrame.MatchString(text):
		b.pyFrame = text
	}
}

// recordText strips the Kubernetes timestamp but keeps the indentation that marks
// continuation lines, then reports whether the record body was indented.
func recordText(line string) (text string, indented bool) {
	if stamp, rest, ok := strings.Cut(line, " "); ok {
		if _, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
			line = rest
		}
	}
	indented = strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
	return strings.TrimSpace(line), indented
}

// continuation reports whether text extends the open block and whether it is a
// cause (kept as evidence) or only detail (frames, stack, locations).
func continuation(text string, indented bool, state stackState, cur *openBlock) (role string, next stackState, ok bool) {
	switch {
	case indented:
		return "detail", state, true
	case state == stackPython && pythonFrame.MatchString(text):
		return "detail", state, true // a shipper that strips indentation
	case state == stackPython && cur.source && !exceptionForm.MatchString(text):
		return "detail", state, true // the statement the frame above it runs
	case causeLine.MatchString(text):
		return "cause", state, true
	case frameLine.MatchString(text):
		return "detail", state, true
	case pythonChain.MatchString(text):
		return "detail", stackPythonChain, true
	case state == stackPythonChain && strings.HasPrefix(text, "Traceback ("):
		return "detail", stackPython, true
	case state == stackPython && pythonTerminal.MatchString(text):
		return "cause", stackNone, true
	case goStackHeader.MatchString(text):
		return "detail", stackGo, true
	case state == stackGo && goCallLine.MatchString(text):
		return "detail", stackGo, true
	case terminationEnd.MatchString(text):
		return "cause", stackNone, true
	case cur.severity && len(cur.causes) == 0 && exceptionForm.MatchString(text):
		return "cause", state, true // the throwable logged with a severity record
	case len(cur.causes) == 0 && rubyAborted.MatchString(cur.header):
		return "cause", state, true
	}
	return "", state, false
}

// keptCauses returns cause indexes in log order. A middle cause is chosen by how
// many words it adds beyond the header and the causes before it.
func keptCauses(b *openBlock) []int {
	n := len(b.causes)
	if n <= maxBlockLines-1 {
		all := make([]int, n)
		for i := range all {
			all[i] = i
		}
		return all
	}
	known := map[string]bool{}
	learn := func(text string) int {
		novel := 0
		for _, w := range wordToken.FindAllString(strings.ToLower(text), -1) {
			if !known[w] {
				known[w] = true
				novel++
			}
		}
		return novel
	}
	learn(b.header)
	learn(b.causes[0])
	best, bestScore := -1, 0
	for i := 1; i < n-1; i++ {
		if score := learn(b.causes[i]); score >= bestScore {
			best, bestScore = i, score
		}
	}
	return []int{0, best, n - 1}
}

func boundLine(line string) (string, bool) {
	if len(line) <= maxBlockLineBytes {
		return line, false
	}
	cut := line[:maxBlockLineBytes]
	for !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + failureBlockTailEnd, true
}
