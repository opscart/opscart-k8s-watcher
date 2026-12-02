package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// Test-only candidate redaction of selected failure blocks. Nothing here is
// reachable from the request path. Selected raw lines are consumed in memory;
// only the redacted entries and omission reasons are ever reported.

type redactionPolicy struct {
	classNames    bool // permit a launcher's main class name
	useStructured bool // prefer the existing structured extractor for Java diagnostics
}

type redactedBlock struct {
	Entries   []string
	Omissions []string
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
	var structured []string
	if policy.useStructured {
		structured = strings.Split(sanitizedLogExcerpt(data), "\n")
	}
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
		for _, line := range block.Lines {
			redactLine(line, policy, structured, add, omit)
		}
		out = append(out, redacted)
	}
	return out
}

func redactLine(line string, policy redactionPolicy, structured []string, add, omit func(string)) {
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
			for _, candidate := range structured {
				if strings.HasPrefix(candidate, prefix+" ") && strings.Contains(candidate, "status_code=") {
					entry = candidate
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

// candidateExcerpt keeps independent blocks apart with a separator line.
func candidateExcerpt(blocks []redactedBlock) string {
	var parts []string
	for _, b := range blocks {
		parts = append(parts, strings.Join(b.Entries, "\n"))
	}
	return strings.Join(parts, "\n--\n")
}

var redactionSeeds = []string{"SEED-PW-1", "SEED-TOKEN", "sk_live_SEED123", "10.1.2.3", "5432", "/app/main.py", "/etc/app/ve.xml", "alice@example.org"}

func TestFailureBlockRedactionCandidates(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient' from /etc/app/ve.xml; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	for _, tc := range []struct {
		name   string
		lines  []string
		policy redactionPolicy
		want   []redactedBlock
	}{
		{"launcher with class names permitted", []string{
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
			"ERROR heartbeat: downstream returned 503 token=SEED-TOKEN",
		}, redactionPolicy{classNames: true, useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found main_class=com.example.missing.Main", "Caused by: ClassNotFoundException"}, []string{omitMessage}},
			{nil, []string{omitFreeText}},
		}},
		{"launcher with class names not permitted", []string{
			"Error: Could not find or load main class com.example.missing.Main",
			"Caused by: java.lang.ClassNotFoundException: com.example.missing.Main",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found", "Caused by: ClassNotFoundException"}, []string{omitClassNotAllow, omitMessage}},
		}},
		{"launcher class that looks like a credential", []string{
			"Error: Could not find or load main class sk_live_SEED123",
		}, redactionPolicy{classNames: true, useStructured: true}, []redactedBlock{
			{[]string{"launcher_error=main_class_not_found"}, []string{omitClassUnsafe}},
		}},
		{"python exception message withheld", []string{
			"Traceback (most recent call last):",
			`  File "/app/main.py", line 10, in <module>`,
			"ValueError: could not connect to db password=SEED-PW-1",
			"ERROR heartbeat status=503",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"ValueError"}, []string{omitBoilerplate, omitMessage}},
			{nil, []string{omitFreeText}},
		}},
		{"go runtime panic keeps its fixed reason, drops operands", []string{
			"panic: runtime error: index out of range [3] with length 3",
			"goroutine 1 [running]:",
			"main.main()",
			"exit status 2",
			"ERROR heartbeat failed: status 503",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"panic=runtime_error reason=index_out_of_range", "exit_status=2"}, nil},
			{nil, []string{omitFreeText}},
		}},
		{"go panic with free-text reason is withheld", []string{
			"panic: dial 10.1.2.3:5432 password=SEED-PW-1: connection refused",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{nil, []string{omitPanicReason}},
		}},
		{"node connection refusal keeps the symbol, drops the address", []string{
			"Error: connect ECONNREFUSED 10.1.2.3:5432",
			"    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16) {",
			`{"level":"error","msg":"downstream call failed","status":503}`,
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"error=ECONNREFUSED syscall=connect"}, []string{omitAddress}},
			{[]string{"status=503"}, nil},
		}},
		{"sdk diagnostic on the exception line", []string{
			"ERROR 1 --- [main] o.s.boot.SpringApplication : Application run failed",
			wrapper, springFrame, veWithAllFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative,
			"ERROR heartbeat status=503 password=SEED-PW-1",
		}, redactionPolicy{useStructured: true}, []redactedBlock{
			{[]string{"BeanCreationException", instantiated}, []string{omitFreeText, omitMessage, omitNativeBlock}},
			{nil, []string{omitFreeText}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte(stamped(tc.lines...))
			got := redactFailureSelection(data, selectFailureBlocks(data), tc.policy)
			if fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Errorf("redacted = %q\nwant      %q", got, tc.want)
			}
			if len(got) != len(selectFailureBlocks(data).Blocks) {
				t.Error("independent blocks were merged or dropped")
			}
			everything := fmt.Sprint(got)
			for _, seed := range redactionSeeds {
				if strings.Contains(everything, seed) {
					t.Errorf("seeded value %q survived redaction", seed)
				}
			}
			if excerpt := candidateExcerpt(got); len(excerpt) > maxLogExcerptBytes {
				t.Errorf("candidate excerpt is %d bytes", len(excerpt))
			}
			t.Logf("entries=%q omissions=%q", entriesOf(got), omissionsOf(got))
		})
	}
}

func entriesOf(blocks []redactedBlock) [][]string {
	var out [][]string
	for _, b := range blocks {
		out = append(out, b.Entries)
	}
	return out
}

func omissionsOf(blocks []redactedBlock) [][]string {
	var out [][]string
	for _, b := range blocks {
		out = append(out, b.Omissions)
	}
	return out
}

// Regression: SDK status and symbol, including the native-only shape where a blank
// record precedes Status:. The selector drops that Status line, so the selector
// alone loses the diagnostic; the existing structured extractor keeps it.
func TestFailureBlockRedactionKeepsStructuredSDKDiagnostic(t *testing.T) {
	const wrapper = "org.example.boot.BeanCreationException: Error creating bean 'veClient'; nested exception is example.sdk.VeException: Failed to instantiate LibraryContext object"
	nativeOnly := []string{wrapper, springFrame, veWithoutFacts, veFrame, nativeHeaderLn, nativeFrame, "", veNative}
	data := []byte(stamped(nativeOnly...))
	selection := selectFailureBlocks(data)

	for _, line := range selection.Blocks[0].Lines {
		if strings.Contains(line, "Status:") {
			t.Fatal("selector unexpectedly retained the native Status line; update this comparison")
		}
	}
	extractor := sanitizedLogExcerpt(data)
	if !strings.Contains(extractor, instantiated) {
		t.Fatalf("existing extractor lost the diagnostic: %q", extractor)
	}
	selectorOnly := candidateExcerpt(redactFailureSelection(data, selection, redactionPolicy{}))
	if strings.Contains(selectorOnly, "status_code=571") || strings.Contains(selectorOnly, "VE_ERROR_CANNOT_VERIFY_CERT") {
		t.Fatalf("selector-only flow should show the gap: %q", selectorOnly)
	}
	flow := candidateExcerpt(redactFailureSelection(data, selection, redactionPolicy{useStructured: true}))
	if !strings.Contains(flow, instantiated) {
		t.Errorf("new flow lost the status and symbol: %q", flow)
	}
	t.Logf("extractor=%q selectorOnly=%q flow=%q", extractor, selectorOnly, flow)
}

// Utility: the launcher's missing class survives when class names are permitted,
// and a refused connection keeps its symbol while the internal address does not.
func TestFailureBlockRedactionUtility(t *testing.T) {
	launcher := []byte(stamped("Error: Could not find or load main class com.example.missing.Main"))
	got := candidateExcerpt(redactFailureSelection(launcher, selectFailureBlocks(launcher), redactionPolicy{classNames: true, useStructured: true}))
	if !strings.Contains(got, "main_class=com.example.missing.Main") {
		t.Errorf("missing main class lost: %q", got)
	}
	refused := []byte(stamped("Error: connect ECONNREFUSED 10.1.2.3:5432"))
	got = candidateExcerpt(redactFailureSelection(refused, selectFailureBlocks(refused), redactionPolicy{useStructured: true}))
	if !strings.Contains(got, "ECONNREFUSED") || strings.Contains(got, "10.1.2.3") || strings.Contains(got, "5432") {
		t.Errorf("refusal not preserved cleanly: %q", got)
	}
}
