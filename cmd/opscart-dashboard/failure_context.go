package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/opscart/opscart-k8s-watcher/pkg/logsignal"
)

// The excerpt sent to the provider is built from the selected failure blocks: each
// block's initiating error, its causes with their messages, the relevant source
// frame and any worker or container outcome, with credentials redacted. Structured
// request failures keep the sanitizer's fixed fields. Repeated frames, duplicate
// causes and unrelated chatter are dropped first; if more must go, whatever was
// cut is marked, and a block's innermost cause is the last thing to be dropped.
// Source code a trace prints is never part of it: a frame is reduced to its call,
// file name and line.

const (
	maxFailureContextBytes = 1536
	maxContextLineBytes    = 320
)

type failureContext struct {
	Text      string
	Withheld  []string // reasons any fragment was withheld, deduplicated
	Truncated bool
	// OutcomeOnly: it says how the process ended and no failure of the application.
	OutcomeOnly bool
	// Settled and Isolated say why an empty excerpt left failures out.
	Settled, Isolated bool
	// Earlier: it holds a failure from before records that were not read.
	Earlier bool
}

type contextLine struct {
	text  string
	keep  lineWorth
	moved bool // of a block shown after a failure that it precedes in the log
}

// movedMarker stands before the blocks that precede the selected failure.
const movedMarker = "[earlier in the log]"

// lineWorth is the order in which lines go when the excerpt is too long, the
// least first.
type lineWorth int

const (
	worthOutcome lineWorth = iota // how the process ended
	worthDetail                   // a cause or frame between the first and the innermost
	worthFailure                  // the initiating error, its innermost cause and their frames
	worthLead                     // the same of a failure the local engine cites
	worthPrimary                  // the same of the failure it selects
)

// failureContextExcerpt turns the bounded read into the sanitized excerpt, or an
// empty context when nothing shareable was found.
func failureContextExcerpt(data []byte, known logFailures) failureContext {
	return selectedFailureContext(data, known, excerptRendering{identifiers: logsignal.NewSanitizer().Identifiers})
}

// excerptRendering is what a disclosure policy adds to the general rules:
// what it recognizes in a line, how it replaces machine identifiers, and what
// of its own the last check keeps.
type excerptRendering struct {
	rules       *logsignal.ExcerptRules
	identifiers func(string) string
	fixed       func(string) []logsignal.Span
	// secrets must not stand anywhere in the excerpt. The local evidence,
	// which never leaves, has none.
	secrets excerptSecrets
}

func selectedFailureContext(data []byte, known logFailures, render excerptRendering) failureContext {
	if len(data) > maxRunLogBytes {
		return failureContext{}
	}
	selection := selectFailureBlocks(data, known)
	source := strings.Split(string(data), "\n")
	out := failureContext{OutcomeOnly: selection.outcomeOnly(), Settled: selection.Settled > 0, Isolated: selection.Isolated > 0}
	reasons := map[string]bool{}
	note := func(found []string) {
		for _, reason := range found {
			if !reasons[reason] {
				reasons[reason] = true
				out.Withheld = append(out.Withheld, reason)
			}
		}
	}
	if selection.PrivateKeyWithheld {
		note([]string{withheldPrivateKey})
	}
	var lines []contextLine
	for _, block := range selection.Blocks {
		out.Earlier = out.Earlier || known.endUnread || known.beforeUnread(block.Start)
		lines = append(lines, blockContext(block, source, render.rules, render.secrets, note)...)
	}
	for i := range lines {
		lines[i].text = render.identifiers(render.secrets.redact(lines[i].text))
	}
	lines = fitContext(lines, &out)
	for i, line := range lines {
		if out.Text != "" {
			out.Text += "\n"
		}
		if line.moved && (i == 0 || !lines[i-1].moved) {
			out.Text += movedMarker + "\n"
		}
		out.Text += logsignal.Disclose(line.text, render.fixed)
	}
	if out.Text != "" && len(out.Withheld) > 0 {
		out.Text += "\n[withheld: " + strings.Join(out.Withheld, ", ") + "]"
	}
	return out
}

// absence says why the log yields no excerpt.
func (c failureContext) absence() string {
	switch {
	case c.Isolated:
		return "only_isolated_failures_in_ready_container"
	case c.Settled:
		return "failures_followed_by_success_or_handled"
	}
	return "no_shareable_diagnostic_excerpt"
}

func blockContext(block failureBlock, source []string, rules *logsignal.ExcerptRules, secrets excerptSecrets, note func([]string)) []contextLine {
	var lines []contextLine
	seen := map[string]bool{}
	last := len(block.Lines) - 1
	for i, raw := range block.Lines {
		text := contextText(raw, block, i, source, rules, secrets, note)
		if text == "" || seen[text] {
			continue // a cause repeated verbatim adds nothing
		}
		seen[text] = true
		worth, whole := worthDetail, worthFailure
		switch {
		case block.Primary:
			whole = worthPrimary
		case block.Lead:
			whole = worthLead
		}
		outcome := block.Outcome || i > 0 && terminationEnd.MatchString(raw)
		switch {
		case outcome:
			worth = worthOutcome
		case i == 0 || i == last || i == last-1 && terminationEnd.MatchString(block.Lines[last]):
			worth = whole
		}
		lines = append(lines, contextLine{text, worth, block.Moved})
		if frame := block.After[i]; frame != "" {
			if at := logsignal.ExcerptFrame(frame); at != "" {
				lines = append(lines, contextLine{"  " + at, worth, block.Moved})
			}
		}
	}
	if block.Truncated {
		lines = append(lines, contextLine{"[line truncated]", worthFailure, block.Moved})
	}
	return lines
}

// contextText renders one selected line. A structured request failure keeps the
// sanitizer's fixed fields; any other line keeps its words with credentials removed.
func contextText(raw string, block failureBlock, index int, source []string, rules *logsignal.ExcerptRules, secrets excerptSecrets, note func([]string)) string {
	if _, _, _, isCause := parseJavaCause(raw); !isCause {
		entry := sanitizedLogEntry(raw).String()
		if trace := strings.HasPrefix(raw, "{") && !strings.Contains(entry, "status="); entry != "" && !trace {
			return entry
		}
	}
	if block.Truncated {
		// The selection is cut for length, perhaps inside a credential. The
		// whole line is sanitized before it is bounded.
		raw, _ = recordText(source[block.Positions[index]])
	}
	text, withheld := logsignal.ExcerptLine(raw, rules)
	note(withheld)
	if text, _ = boundLine(secrets.redact(text)); text == "" { // whole values, before a cut
		return ""
	}
	_, _, diag, isCause := parseJavaCause(raw)
	if isCause && diag.known() && !strings.Contains(text, diag.symbol) {
		text += " [" + diag.fields() + "]" // stated after a value that withheld the rest of the line
	}
	if isCause && !diag.known() {
		// A native status after this exception's native block is part of its
		// diagnostic even though the message does not repeat it.
		segment := strings.Split(sanitizedLogExcerpt([]byte(strings.Join(exceptionSegment(source, block.Positions[index], block.End), "\n"))), "\n")
		label, _, _, _ := parseJavaCause(raw)
		for _, candidate := range segment {
			if (candidate == label || strings.HasPrefix(candidate, label+" ")) && strings.Contains(candidate, "status_code=") {
				_, fields, _ := strings.Cut(candidate, "status_code=")
				text += " [status_code=" + fields + "]"
			}
		}
	}
	return text
}

// exceptionSegment returns the source lines of one exception and its continuation
// lines: from its own line to just before the next exception line. A native block
// header, its frames and its status line belong to the exception before it, as the
// existing extractor attaches them. A diagnostic is only ever read from this
// segment, never matched by exception class across the log.
func exceptionSegment(source []string, from, end int) []string {
	to := end + 1
	for i := from + 1; i <= end && i < len(source); i++ {
		text, _ := recordText(source[i])
		if nativeHeader.MatchString(text) {
			continue
		}
		if _, _, _, ok := parseJavaCause(text); ok {
			to = i
			break
		}
	}
	return source[from:to]
}

// fitContext applies the byte budget: long lines are cut with an explicit marker,
// then lines go by their worth, the oldest of the least first.
func fitContext(lines []contextLine, out *failureContext) []contextLine {
	for i := range lines {
		if len(lines[i].text) > maxContextLineBytes {
			cut := lines[i].text[:maxContextLineBytes]
			for !validUTF8(cut) {
				cut = cut[:len(cut)-1]
			}
			lines[i].text = cut + "…[line truncated]"
			out.Truncated = true
		}
	}
	size := func() int {
		total := 0
		for _, line := range lines {
			total += len(line.text) + 1
		}
		if slices.ContainsFunc(lines, func(l contextLine) bool { return l.moved }) {
			total += len(movedMarker) + 1
		}
		return total
	}
	omitted := 0
	drop := func(match func(contextLine) bool) {
		for size() > maxFailureContextBytes {
			removed := false
			for i, line := range lines {
				if match(line) {
					lines = append(lines[:i], lines[i+1:]...)
					omitted++
					removed = true
					break
				}
			}
			if !removed {
				return
			}
		}
	}
	for worth := worthOutcome; worth <= worthPrimary; worth++ {
		drop(func(line contextLine) bool { return line.keep == worth })
	}
	if omitted > 0 {
		out.Truncated = true
		lines = append(lines, contextLine{text: fmt.Sprintf("[truncated: %d lines omitted]", omitted), keep: worthPrimary})
	}
	return lines
}

func validUTF8(s string) bool { return strings.ToValidUTF8(s, "�") == s }
