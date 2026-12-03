package main

import (
	"fmt"
	"regexp"
	"strings"
)

// The excerpt sent to the provider is built from the selected failure blocks: each
// block's initiating error, its causes with their messages, the relevant source
// frame and any worker or container outcome, with credentials redacted. Structured
// request failures keep the sanitizer's fixed fields. Repeated frames, duplicate
// causes and unrelated chatter are dropped first; if more must go, whatever was
// cut is marked, and a block's innermost cause is the last thing to be dropped.

const (
	maxFailureContextBytes = 1536
	maxContextLineBytes    = 320
)

var pythonFileLine = regexp.MustCompile(`^File "([^"]*)", line (\d+)(?:, in (.+))?$`)

type failureContext struct {
	Text      string
	Withheld  []string // reasons any fragment was withheld, deduplicated
	Truncated bool
}

type contextLine struct {
	text      string
	essential bool // initiating error, innermost cause, frame, outcome
}

// failureContextExcerpt turns the bounded read into the sanitized excerpt, or an
// empty context when nothing shareable was found.
func failureContextExcerpt(data []byte) failureContext {
	if len(data) > int(investigationLogMaxBytes) {
		return failureContext{}
	}
	selection := selectFailureBlocks(data)
	source := strings.Split(string(data), "\n")
	var out failureContext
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
		lines = append(lines, blockContext(block, source, note)...)
	}
	lines = fitContext(lines, &out)
	for _, line := range lines {
		if out.Text != "" {
			out.Text += "\n"
		}
		out.Text += line.text
	}
	if out.Text != "" && len(out.Withheld) > 0 {
		out.Text += "\n[withheld: " + strings.Join(out.Withheld, ", ") + "]"
	}
	return out
}

func blockContext(block failureBlock, source []string, note func([]string)) []contextLine {
	var lines []contextLine
	seen := map[string]bool{}
	last := len(block.Lines) - 1
	for i, raw := range block.Lines {
		text := contextText(raw, block, i, source, note)
		if text == "" || seen[text] {
			continue // a cause repeated verbatim adds nothing
		}
		seen[text] = true
		essential := i == 0 || i == last || terminationEnd.MatchString(raw)
		lines = append(lines, contextLine{text, essential})
		if frame := block.After[i]; frame != "" {
			for _, frameLine := range strings.Split(frame, "\n") {
				lines = append(lines, contextLine{"  " + contextFrame(frameLine, note), i == 0 || i == last})
			}
		}
	}
	if block.Truncated {
		lines = append(lines, contextLine{"[line truncated]", true})
	}
	return lines
}

// contextText renders one selected line. A structured request failure keeps the
// sanitizer's fixed fields; any other line keeps its words with credentials removed.
func contextText(raw string, block failureBlock, index int, source []string, note func([]string)) string {
	if _, _, _, isCause := parseJavaCause(raw); !isCause {
		if entry := sanitizedLogEntry(raw).String(); entry != "" {
			return entry
		}
	}
	text, withheld := redactDiagnosticText(raw)
	note(withheld)
	if _, _, diag, isCause := parseJavaCause(raw); isCause && !diag.known() {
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

// contextFrame keeps a Python frame's file name but not its directories.
func contextFrame(frame string, note func([]string)) string {
	if m := pythonFileLine.FindStringSubmatch(frame); m != nil {
		file := m[1][strings.LastIndex(m[1], "/")+1:]
		frame = fmt.Sprintf("File %q, line %s", file, m[2])
		if m[3] != "" {
			frame += ", in " + m[3]
		}
	}
	text, withheld := redactDiagnosticText(frame)
	note(withheld)
	return text
}

// fitContext applies the byte budget: long lines are cut with an explicit marker,
// then non-essential lines go (oldest first), then the oldest essential ones.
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
	drop(func(line contextLine) bool { return !line.essential })
	drop(func(contextLine) bool { return true })
	if omitted > 0 {
		out.Truncated = true
		lines = append(lines, contextLine{fmt.Sprintf("[truncated: %d lines omitted]", omitted), true})
	}
	return lines
}

func validUTF8(s string) bool { return strings.ToValidUTF8(s, "�") == s }
