package main

import (
	"regexp"
	"strings"
)

// Candidate redaction of selected failure blocks, shared by the Evidence page
// preview and its tests. It turns raw block lines into entries safe to show and
// reasons for what was withheld; raw text never leaves this function's callers.

type redactionPolicy struct {
	classNames    bool // permit a launcher's main class name
	useStructured bool // prefer the existing structured extractor for Java diagnostics
}

type redactedBlock struct {
	Entries   []string `json:"entries"`
	Omissions []string `json:"omissions"`
}

const (
	omitMessage       = "message_withheld"
	omitAddress       = "address_removed"
	omitFreeText      = "unrecognized_free_text"
	omitClassNotAllow = "main_class_name_not_permitted"
	omitClassUnsafe   = "main_class_name_unsafe"
	omitPanicReason   = "panic_reason_withheld"
	omitNativeBlock   = "native_block_message_withheld"
	omitBoilerplate   = "boilerplate_header"
	omitAmbiguous     = "diagnostic_association_ambiguous"
)

var (
	launcherMissing = regexp.MustCompile(`^Error: Could not find or load main class (\S+)$`)
	javaClassName   = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,9}$`)
	goRuntimePanic  = regexp.MustCompile(`^panic: runtime error: (index out of range|slice bounds out of range|invalid memory address or nil pointer dereference|integer divide by zero)\b`)
	nodeSyscall     = regexp.MustCompile(`^Error: (connect|read|write|listen|getaddrinfo) (E[A-Z0-9]{3,})\b`)
	exitStatus      = regexp.MustCompile(`^exit status (\d{1,3})$`)
)

// safeClassName admits a dotted identifier whose segments pass the sanitizer's
// existing label and credential-prefix screen.
func safeClassName(name string) bool {
	if len(name) > 128 || !javaClassName.MatchString(name) {
		return false
	}
	for _, segment := range strings.Split(name, ".") {
		if !safeLogLabel(strings.ToLower(strings.ReplaceAll(segment, "$", "_"))) {
			return false
		}
	}
	return true
}

func redactFailureSelection(data []byte, selection failureSelection, policy redactionPolicy) []redactedBlock {
	source := strings.Split(string(data), "\n")
	var out []redactedBlock
	for _, block := range selection.Blocks {
		var redacted redactedBlock
		add := func(entry string) {
			for _, existing := range redacted.Entries {
				if existing == entry {
					return
				}
			}
			redacted.Entries = append(redacted.Entries, entry)
		}
		omit := func(reason string) {
			for _, existing := range redacted.Omissions {
				if existing == reason {
					return
				}
			}
			redacted.Omissions = append(redacted.Omissions, reason)
		}
		for i, line := range block.Lines {
			var segment []string
			if policy.useStructured {
				segment = strings.Split(sanitizedLogExcerpt([]byte(strings.Join(exceptionSegment(source, block.Positions[i], block.End), "\n"))), "\n")
			}
			redactLine(line, policy, segment, add, omit)
		}
		out = append(out, redacted)
	}
	return out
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

// redactLine renders one selected line. segment holds the existing extractor's
// output for that line's own exception segment (nil when not requested).
func redactLine(line string, policy redactionPolicy, segment []string, add, omit func(string)) {
	switch {
	case strings.HasPrefix(line, "Traceback ("):
		omit(omitBoilerplate)
	case launcherMissing.MatchString(line):
		name := launcherMissing.FindStringSubmatch(line)[1]
		entry := "launcher_error=main_class_not_found"
		switch {
		case !policy.classNames:
			omit(omitClassNotAllow)
		case !safeClassName(name):
			omit(omitClassUnsafe)
		default:
			entry += " main_class=" + name
		}
		add(entry)
	case goRuntimePanic.MatchString(line):
		reason := strings.ReplaceAll(goRuntimePanic.FindStringSubmatch(line)[1], " ", "_")
		add("panic=runtime_error reason=" + strings.ReplaceAll(strings.ReplaceAll(reason, "invalid_memory_address_or_nil_pointer_dereference", "nil_pointer_dereference"), "-", "_"))
	case strings.HasPrefix(line, "panic: "):
		omit(omitPanicReason)
	case exitStatus.MatchString(line):
		add("exit_status=" + exitStatus.FindStringSubmatch(line)[1])
	case nodeSyscall.MatchString(line):
		m := nodeSyscall.FindStringSubmatch(line)
		add("error=" + m[2] + " syscall=" + m[1])
		omit(omitAddress)
	case nativeHeader.MatchString(line):
		omit(omitNativeBlock)
	default:
		if label, _, diag, ok := parseJavaCause(line); ok {
			prefix := label // already carries any "Caused by: " prefix
			entry := prefix
			if diag.known() {
				entry = sanitizedLogEntry(line).String()
			}
			for _, candidate := range segment {
				switch {
				case candidate == prefix || strings.HasPrefix(candidate, prefix+" "):
					if strings.Contains(candidate, "status_code=") {
						entry = candidate
					}
				case strings.HasPrefix(candidate, "status_code="):
					omit(omitAmbiguous) // the extractor could not attach it to this exception
				}
			}
			add(entry)
			omit(omitMessage)
			return
		}
		if entry := sanitizedLogEntry(line).String(); entry != "" {
			add(entry)
			return
		}
		omit(omitFreeText)
	}
}
